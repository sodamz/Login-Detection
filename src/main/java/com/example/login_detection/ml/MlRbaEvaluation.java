package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.dto.LoginFeaturesResponse.AccountBehavior;
import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.service.NetworkSignalService;
import com.example.login_detection.service.RuleDetectionService;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipFile;

/**
 * PUBLIC DATA: the app's detection replayed on the RBA login data set (Wiefling, Jørgensen, Thunem and Lo Iacono,
 * "Pump Up Password Security! Evaluating and Enhancing Risk-Based Authentication on a Real-World Large-Scale Online
 * Service", ACM TOPS 2022, doi:10.1145/3546069; CC BY 4.0): 33M logins of 3.3M users of a Norwegian single sign-on
 * service, with the operator's account-takeover labels. Download rba-dataset.zip from
 * https://zenodo.org/record/6782156 (not bundled here); it is read straight from the zip.
 *
 * The authors synthesised the feature values from the real logins: each user's sequence of "seen before / new" IP
 * addresses, countries and user agents follows the real data, but the values themselves are random (a country code
 * is not the real country). So only comparisons with the account's own history are meaningful here: new IP, new
 * user agent, new country, failures, time between attempts, hour of day and cross-account failures from one IP.
 * Distance, impossible travel and cloud/VPN networks cannot be checked and are left out.
 *
 * Every attempt is replayed in time order. For each successful login the features are computed the way
 * LoginFeatureService does, from the account's earlier attempts only, and passed to the deployed code:
 * LoginMlScorer.assessBehavior (V8 model), MlStepUpPolicy and RuleDetectionService with the new-country signal.
 * Mapping to the app: confirmed history = earlier successful logins not labelled takeover; trusted device = the
 * user agent of an earlier confirmed login (generous to attackers: the real cookie cannot be copied with the user
 * agent string); email-code failures = 0 (no second factor in the data); typo detection unavailable, so recent
 * failures on a trusted device are reported as a separate variant.
 */
public final class MlRbaEvaluation {
    private static final long FAILURE_WINDOW_MS = 10 * 60_000L;
    private static final long BEHAVIOR_WINDOW_MS = 30L * 24 * 3_600_000L;
    private static final int MIN_CONFIRMED_LOGINS = 5;
    private static final int HOURS_PER_BUCKET = 4;
    private static final int BASE_MODEL_SAMPLE = 20;

    enum Group { TAKEOVER, ATTACK_IP, NORMAL }

    enum Outcome { NO_HISTORY, BLOCK, FAILURES, NEW_IP_AND_UA, UNTRUSTED_DEVICE, NEW_COUNTRY, ML, ALLOW }

    private MlRbaEvaluation() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 1) throw new IllegalArgumentException("Usage: MlRbaEvaluation <rba-dataset.zip>");
        new Replay().run(Path.of(args[0])).print();
    }

    /** Small open-addressing set of string hashes; most accounts see only a few values. */
    static final class IntSet {
        private int[] slots = new int[4];
        private int size;

        boolean contains(int value) {
            int key = value == 0 ? 1 : value;
            for (int i = mix(key) & (slots.length - 1); ; i = (i + 1) & (slots.length - 1)) {
                if (slots[i] == 0) return false;
                if (slots[i] == key) return true;
            }
        }

        void add(int value) {
            int key = value == 0 ? 1 : value;
            if (contains(key)) return;
            if (++size * 2 > slots.length) {
                int[] old = slots;
                slots = new int[old.length * 2];
                for (int k : old) if (k != 0) put(k);
            }
            put(key);
        }

        private void put(int key) {
            int i = mix(key) & (slots.length - 1);
            while (slots[i] != 0) i = (i + 1) & (slots.length - 1);
            slots[i] = key;
        }

        private static int mix(int h) {
            h *= 0x9E3779B1;
            return h ^ (h >>> 16);
        }

        boolean isEmpty() {
            return size == 0;
        }
    }

    static final class Account {
        long lastAttemptMs = Long.MIN_VALUE;
        final ArrayDeque<Long> failures = new ArrayDeque<>(2);
        final IntSet ips = new IntSet(), agents = new IntSet(), countries = new IntSet();
        long confirmedCount;
        // confirmed logins of the last 30 days: time, hour bucket, user agent
        long[] times = new long[0];
        int[] buckets = new int[0], uas = new int[0];
        int start, end;

        void confirm(long at, int bucket, int ua) {
            prune(at);
            if (end == times.length) {
                int live = end - start, capacity = Math.max(4, live * 2);
                times = Arrays.copyOf(Arrays.copyOfRange(times, start, end), capacity);
                buckets = Arrays.copyOf(Arrays.copyOfRange(buckets, start, end), capacity);
                uas = Arrays.copyOf(Arrays.copyOfRange(uas, start, end), capacity);
                start = 0;
                end = live;
            }
            times[end] = at;
            buckets[end] = bucket;
            uas[end++] = ua;
        }

        void prune(long at) {
            while (start < end && times[start] < at - BEHAVIOR_WINDOW_MS) start++;
        }
    }

    record Login(Group group, LoginFeaturesResponse features, long otherAccounts, boolean newCountry) {
    }

    static final class Results {
        final Map<Group, long[]> outcomes = new EnumMap<>(Group.class);
        final Map<Group, long[]> failureVariant = new EnumMap<>(Group.class);
        final Map<Group, List<Double>> v8 = new EnumMap<>(Group.class);
        final Map<Group, List<Double>> base = new EnumMap<>(Group.class);
        final Map<Group, long[]> signals = new EnumMap<>(Group.class); // newIp, newUa, newCountry, failures>0, scored
        long rows, users, outOfOrder, successes;
        double v8Cutoff;

        Results() {
            for (Group g : Group.values()) {
                outcomes.put(g, new long[Outcome.values().length]);
                failureVariant.put(g, new long[1]);
                v8.put(g, new ArrayList<>());
                base.put(g, new ArrayList<>());
                signals.put(g, new long[5]);
            }
        }

        void print() {
            System.out.printf(Locale.ROOT, "PUBLIC DATA: RBA login data set, %,d attempts, %,d accounts, %,d successful "
                    + "(%,d out of time order).%n", rows, users, successes, outOfOrder);
            System.out.println("Successful logins by first deciding check (rules order: block, failures, new IP+UA, "
                    + "untrusted device, new country, ML; ALLOW = none fired):");
            System.out.printf(Locale.ROOT, "%-10s %10s", "group", "logins");
            for (Outcome o : Outcome.values()) System.out.printf(Locale.ROOT, " %16s", o);
            System.out.println();
            for (Group g : Group.values()) {
                long[] c = outcomes.get(g);
                long total = Arrays.stream(c).sum();
                long withHistory = total - c[Outcome.NO_HISTORY.ordinal()];
                System.out.printf(Locale.ROOT, "%-10s %10d", g, total);
                for (Outcome o : Outcome.values()) {
                    double share = o == Outcome.NO_HISTORY ? (double) c[o.ordinal()] / total
                            : (double) c[o.ordinal()] / withHistory;
                    System.out.printf(Locale.ROOT, " %8d (%5.1f%%)", c[o.ordinal()], 100 * share);
                }
                System.out.println();
            }
            System.out.println("(NO_HISTORY share is of all logins; the others are of logins with confirmed history.)");
            System.out.println("All successful logins, including those without history (which the app always challenges):");
            for (Group g : Group.values()) {
                long[] c = outcomes.get(g);
                long total = Arrays.stream(c).sum();
                System.out.printf(Locale.ROOT, "  %-10s challenged or blocked %5.1f%%%n", g,
                        pct(total - c[Outcome.ALLOW.ordinal()], total));
            }
            System.out.println("Signals among logins with history (new IP / new UA / new country / any failure in 10 min / "
                    + "V8 scored):");
            for (Group g : Group.values()) {
                long[] s = signals.get(g);
                long[] c = outcomes.get(g);
                long withHistory = Arrays.stream(c).sum() - c[Outcome.NO_HISTORY.ordinal()];
                System.out.printf(Locale.ROOT, "  %-10s %5.1f%% / %5.1f%% / %5.1f%% / %5.1f%% / %5.1f%%%n", g,
                        pct(s[0], withHistory), pct(s[1], withHistory), pct(s[2], withHistory), pct(s[3], withHistory),
                        pct(s[4], withHistory));
            }
            System.out.println("Variant: also step up a trusted device after any failure in 10 min (app does so only "
                    + "for non-typo failures), share of logins with history now allowed:");
            for (Group g : Group.values()) {
                long[] c = outcomes.get(g);
                long withHistory = Arrays.stream(c).sum() - c[Outcome.NO_HISTORY.ordinal()];
                long allowed = c[Outcome.ALLOW.ordinal()] - failureVariant.get(g)[0];
                System.out.printf(Locale.ROOT, "  %-10s %5.1f%% allowed (was %5.1f%%)%n", g, pct(allowed, withHistory),
                        pct(c[Outcome.ALLOW.ordinal()], withHistory));
            }
            System.out.printf(Locale.ROOT, "Deployed V8 model (cutoff %.4f), scored logins:%n", v8Cutoff);
            ranking("V8 behaviour model", v8);
            System.out.printf(Locale.ROOT, "Base model iforest-v2 / trusted-device iforest, NORMAL sampled 1 in %d:%n",
                    BASE_MODEL_SAMPLE);
            ranking("base isolation forest", base);
            System.out.println("Limits: synthesised values (README: plausible but artificial), operator labels cover "
                    + "only noticed takeovers, no second factor or device cookie in the data, geography meaningless.");
        }

        private void ranking(String name, Map<Group, List<Double>> scores) {
            double[] normal = sorted(scores.get(Group.NORMAL));
            for (Group g : List.of(Group.TAKEOVER, Group.ATTACK_IP)) {
                double[] positive = sorted(scores.get(g));
                if (positive.length == 0 || normal.length == 0) continue;
                System.out.printf(Locale.ROOT, "  %s: %s n=%d vs NORMAL n=%d, AUC %.3f%n", name, g, positive.length,
                        normal.length, auc(positive, normal));
                if (scores == v8) {
                    System.out.printf(Locale.ROOT, "    at deployed cutoff: %s %.1f%% vs NORMAL %.1f%% flagged%n", g,
                            100 * above(positive, v8Cutoff), 100 * above(normal, v8Cutoff));
                }
                double lastCut = Double.NaN;
                for (double q : new double[] {.95, .90, .80}) {
                    double cut = normal[(int) Math.min(normal.length - 1, Math.floor(q * normal.length))];
                    if (cut == lastCut) continue; // tied scores give the same cutoff
                    lastCut = cut;
                    System.out.printf(Locale.ROOT, "    NORMAL flagged %4.1f%% -> %s %.1f%%%n", 100 * above(normal, cut),
                            g, 100 * above(positive, cut));
                }
            }
        }
    }

    static double pct(long part, long whole) {
        return whole == 0 ? Double.NaN : 100.0 * part / whole;
    }

    static double[] sorted(List<Double> values) {
        double[] array = values.stream().mapToDouble(Double::doubleValue).toArray();
        Arrays.sort(array);
        return array;
    }

    static double above(double[] sortedScores, double cutoff) {
        int i = Arrays.binarySearch(sortedScores, cutoff);
        if (i < 0) i = -i - 1;
        else while (i > 0 && sortedScores[i - 1] == cutoff) i--;
        return (double) (sortedScores.length - i) / sortedScores.length;
    }

    /** Probability that a random positive outscores a random negative, ties counted half. */
    static double auc(double[] positive, double[] negative) {
        double sum = 0;
        for (double p : positive) {
            int lo = lower(negative, p), hi = upper(negative, p);
            sum += lo + (hi - lo) / 2.0;
        }
        return sum / ((double) positive.length * negative.length);
    }

    private static int lower(double[] a, double v) {
        int lo = 0, hi = a.length;
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            if (a[mid] < v) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }

    private static int upper(double[] a, double v) {
        int lo = 0, hi = a.length;
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            if (a[mid] <= v) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }

    static final class Replay {
        private final Map<Long, Account> accounts = new HashMap<>(8_000_000);
        private final Map<Integer, Map<Long, Integer>> ipFailures = new HashMap<>();
        private final ArrayDeque<long[]> failureQueue = new ArrayDeque<>(); // time, ip hash, user
        private final LoginMlScorer scorer = new LoginMlScorer();
        private final MlStepUpPolicy policy = new MlStepUpPolicy(true,
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_CUTOFF), Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_NOTIFY_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_NOTIFY_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_SINGLE_MISMATCH_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_SINGLE_MISMATCH_CUTOFF));
        private final RuleDetectionService rules = new RuleDetectionService(null);
        private final Results results = new Results();
        private long normalSeen;

        Results run(Path zip) throws IOException {
            results.v8Cutoff = Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_CUTOFF);
            try (var file = new ZipFile(zip.toFile())) {
                var entry = file.getEntry("rba-dataset.csv");
                try (var reader = new BufferedReader(new InputStreamReader(file.getInputStream(entry),
                        StandardCharsets.UTF_8), 1 << 20)) {
                    reader.readLine();
                    String[] fields = new String[16];
                    long previousMs = Long.MIN_VALUE;
                    for (String line; (line = reader.readLine()) != null; ) {
                        while (!split(line, fields)) line = line + "\n" + reader.readLine();
                        long at = epochMillis(fields[1]);
                        if (at < previousMs) results.outOfOrder++;
                        previousMs = Math.max(previousMs, at);
                        replay(fields, at);
                        if (++results.rows % 5_000_000 == 0) {
                            System.err.printf(Locale.ROOT, "%,d rows%n", results.rows);
                        }
                    }
                }
            }
            results.users = accounts.size();
            return results;
        }

        private void replay(String[] f, long at) {
            long user = Long.parseLong(f[2]);
            int ip = f[4].hashCode(), country = f[5].hashCode(), ua = f[9].hashCode();
            boolean success = "True".equals(f[13]), attackIp = "True".equals(f[14]), takeover = "True".equals(f[15]);
            int hourBucket = Integer.parseInt(f[1], 11, 13, 10) / HOURS_PER_BUCKET;
            Account account = accounts.computeIfAbsent(user, key -> new Account());
            while (!account.failures.isEmpty() && account.failures.peekFirst() < at - FAILURE_WINDOW_MS) {
                account.failures.pollFirst();
            }
            expireIpFailures(at);

            if (success) {
                results.successes++;
                Group group = takeover ? Group.TAKEOVER : attackIp ? Group.ATTACK_IP : Group.NORMAL;
                evaluate(group, account, user, at, ip, country, ua, hourBucket);
            }

            account.lastAttemptMs = at;
            if (!success) {
                account.failures.addLast(at);
                ipFailures.computeIfAbsent(ip, key -> new HashMap<>(2)).merge(user, 1, Integer::sum);
                failureQueue.addLast(new long[] {at, ip, user});
            } else if (!takeover) {
                account.ips.add(ip);
                account.agents.add(ua);
                account.countries.add(country);
                account.confirmedCount++;
                account.confirm(at, hourBucket, ua);
            }
        }

        private void expireIpFailures(long at) {
            while (!failureQueue.isEmpty() && failureQueue.peekFirst()[0] < at - FAILURE_WINDOW_MS) {
                long[] old = failureQueue.pollFirst();
                var users = ipFailures.get((int) old[1]);
                if (users.merge(old[2], -1, Integer::sum) == 0) users.remove(old[2]);
                if (users.isEmpty()) ipFailures.remove((int) old[1]);
            }
        }

        private void evaluate(Group group, Account account, long user, long at, int ip, int country, int ua,
                              int hourBucket) {
            long[] outcome = results.outcomes.get(group);
            boolean history = account.confirmedCount > 0;
            Long sincePrevious = account.lastAttemptMs == Long.MIN_VALUE ? null
                    : Math.max(0, (at - account.lastAttemptMs) / 1000);
            Boolean newIp = history ? !account.ips.contains(ip) : null;
            Boolean newUa = history ? !account.agents.contains(ua) : null;
            Boolean trusted = history ? account.agents.contains(ua) : Boolean.FALSE;
            var features = new LoginFeaturesResponse(null, LocalDateTime.ofEpochSecond(at / 1000, 0, ZoneOffset.UTC),
                    account.failures.size(), sincePrevious, account.confirmedCount, history, newIp, newUa, trusted,
                    behavior(account, at, hourBucket, ua, trusted));
            if (!history) {
                outcome[Outcome.NO_HISTORY.ordinal()]++;
                return;
            }
            var users = ipFailures.get(ip);
            long otherAccounts = users == null ? 0 : users.size() - (users.containsKey(user) ? 1 : 0);
            boolean newCountry = !account.countries.contains(country);

            LoginMlScorer.Assessment behaviorMl = scorer.assessBehavior(features, otherAccounts, 0L);
            Boolean mlStepUp = policy.requiresStepUp(behaviorMl);
            var network = new NetworkSignalService.Assessment(null, newCountry, null, false, null, List.of());
            RuleDetectionResponse decision = rules.evaluate(features, null, mlStepUp, null, null, network, null);

            long[] signal = results.signals.get(group);
            if (newIp) signal[0]++;
            if (newUa) signal[1]++;
            if (newCountry) signal[2]++;
            if (!account.failures.isEmpty()) signal[3]++;
            if (behaviorMl.status() == LoginMlScorer.Status.SCORED) {
                signal[4]++;
                results.v8.get(group).add(behaviorMl.score());
            }
            if (group != Group.NORMAL || normalSeen++ % BASE_MODEL_SAMPLE == 0) {
                var base = scorer.assess(features);
                if (base.status() == LoginMlScorer.Status.SCORED) results.base.get(group).add(base.score());
            }

            Outcome first;
            if ("RESTRICT_ACCESS".equals(decision.recommendedAction())) first = Outcome.BLOCK;
            else if (decision.riskScore() >= 30 && features.failedAttemptsLast10Minutes() >= 3) first = Outcome.FAILURES;
            else if (decision.riskScore() >= 30) first = Outcome.NEW_IP_AND_UA;
            else if (!trusted) first = Outcome.UNTRUSTED_DEVICE;
            else if (newCountry) first = Outcome.NEW_COUNTRY;
            else if (Boolean.TRUE.equals(mlStepUp)) first = Outcome.ML;
            else first = Outcome.ALLOW;
            if (first == Outcome.ALLOW != "ALLOW".equals(decision.recommendedAction())) {
                throw new IllegalStateException("Outcome mapping disagrees with RuleDetectionService");
            }
            outcome[first.ordinal()]++;
            if (first == Outcome.ALLOW && !account.failures.isEmpty()) results.failureVariant.get(group)[0]++;
        }

        private static AccountBehavior behavior(Account account, long at, int hourBucket, int ua, boolean trusted) {
            account.prune(at);
            int count = account.end - account.start;
            if (count < MIN_CONFIRMED_LOGINS) return new AccountBehavior(count, null, null, null);
            int hour = 0, device = 0, deviceHour = 0;
            for (int i = account.start; i < account.end; i++) {
                if (account.buckets[i] == hourBucket) hour++;
                if (account.uas[i] == ua) {
                    device++;
                    if (account.buckets[i] == hourBucket) deviceHour++;
                }
            }
            Double deviceFrequency = trusted ? (double) device / count : 0.0;
            Double deviceHourFrequency = trusted && device > 0 ? (double) deviceHour / device : null;
            return new AccountBehavior(count, (double) hour / count, deviceFrequency, deviceHourFrequency);
        }
    }

    /** Splits one CSV record into fields; false when a quoted field continues on the next line. */
    static boolean split(String line, String[] fields) {
        int field = 0, i = 0, n = line.length();
        var current = new StringBuilder();
        while (true) {
            current.setLength(0);
            if (i < n && line.charAt(i) == '"') {
                i++;
                while (true) {
                    if (i >= n) return false;
                    char c = line.charAt(i++);
                    if (c == '"') {
                        if (i < n && line.charAt(i) == '"') {
                            current.append('"');
                            i++;
                        } else {
                            break;
                        }
                    } else {
                        current.append(c);
                    }
                }
                while (i < n && line.charAt(i) != ',') current.append(line.charAt(i++));
            } else {
                int comma = line.indexOf(',', i);
                int stop = comma < 0 ? n : comma;
                current.append(line, i, stop);
                i = stop;
            }
            if (field < fields.length) fields[field] = current.toString();
            field++;
            if (i >= n) break;
            i++; // comma
        }
        if (field != fields.length) throw new IllegalArgumentException("Expected 16 fields: " + line);
        return true;
    }

    /** "2020-02-03 12:43:30.772" as UTC milliseconds. */
    static long epochMillis(String text) {
        int year = Integer.parseInt(text, 0, 4, 10), month = Integer.parseInt(text, 5, 7, 10),
                day = Integer.parseInt(text, 8, 10, 10), hour = Integer.parseInt(text, 11, 13, 10),
                minute = Integer.parseInt(text, 14, 16, 10), second = Integer.parseInt(text, 17, 19, 10);
        int millis = 0;
        for (int i = 20, scale = 100; i < Math.min(text.length(), 23); i++, scale /= 10) {
            millis += (text.charAt(i) - '0') * scale;
        }
        return LocalDateTime.of(year, month, day, hour, minute, second).toEpochSecond(ZoneOffset.UTC) * 1000 + millis;
    }
}
