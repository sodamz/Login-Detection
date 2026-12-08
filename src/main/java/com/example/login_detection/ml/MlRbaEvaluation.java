package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.dto.LoginFeaturesResponse.AccountBehavior;
import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.service.NetworkSignalService;
import com.example.login_detection.service.RuleDetectionService;
import com.example.login_detection.service.TypingRhythmPolicy;
import com.example.login_detection.service.YoungAccountPolicy;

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
 * V10 ({@link RbaLoginRiskModel}) is trained here: see {@link #evaluateV10} for the honest out-of-sample numbers.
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
    /** One in ATTACK_EVERY normal logins with history is also replayed as each simulated attacker. */
    static final int ATTACK_EVERY = 150;
    /** Non-takeover logins with history kept for the time split: one in SAMPLE_EVERY. */
    private static final int SAMPLE_EVERY = 5;
    /** Folds of the user-grouped cross-validation. */
    static final int FOLDS = 5;
    /** Time check: training = logins before this instant (UTC), test = from it on; about half the takeovers each. */
    static final long SPLIT_MS = LocalDateTime.of(2020, 8, 1, 0, 0).toEpochSecond(ZoneOffset.UTC) * 1000;
    /** Normal logins in the shipped training file, drawn with a fixed seed. */
    static final int TRAINING_NORMALS = 20_000;
    // Same budgets as MlStepUpPolicy: of the normal logins the rules and network would allow, at most 5% step up,
    // 15% step up or notify, and a single fingerprint mismatch steps up in the top 30%.
    static final double STEP_UP_SHARE = .05, NOTIFY_SHARE = .15, SINGLE_MISMATCH_SHARE = .30;

    enum Group { TAKEOVER, ATTACK_IP, NORMAL }

    enum Outcome { NO_HISTORY, BLOCK, FAILURES, NEW_IP_AND_UA, UNTRUSTED_DEVICE, NEW_COUNTRY, ML, YOUNG_ACCOUNT, ALLOW }

    private MlRbaEvaluation() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 1 && args.length != 2) {
            throw new IllegalArgumentException("Usage: MlRbaEvaluation <rba-dataset.zip> [training.csv to write]");
        }
        var results = new Replay().run(Path.of(args[0]));
        results.print();
        evaluateV10(results.samples, args.length == 2 ? Path.of(args[1]) : null);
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
        int lastConfirmedUa;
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

    /** A successful login with history, kept for the time split: rules+network verdict without ML, V8 score, V10 row. */
    record Sample(long at, long user, Group group, boolean allowedWithoutMl, double v8, double[] v10) {
        int fold() {
            return (int) Math.floorMod(user * 0x9E3779B97F4A7C15L >>> 33, (long) FOLDS);
        }
    }

    static final class Results {
        final Map<Group, long[]> outcomes = new EnumMap<>(Group.class);
        final Map<Group, long[]> failureVariant = new EnumMap<>(Group.class);
        final Map<Group, List<Double>> v8 = new EnumMap<>(Group.class);
        final Map<Group, List<Double>> base = new EnumMap<>(Group.class);
        final Map<Group, long[]> signals = new EnumMap<>(Group.class); // newIp, newUa, newCountry, failures>0, scored
        final List<Sample> samples = new ArrayList<>();
        AttackSimulation attacks;
        long rows, users, outOfOrder, successes;
        String deployedVersion;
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
            System.out.println("Successful logins by first deciding check with the deployed ML (" + deployedVersion
                    + "; rules order: block, failures, new IP+UA, untrusted device, new country, ML, young account; ALLOW = none fired)."
                    + " V10 was trained on these takeovers, so its ML column is in-sample: use the cross-validation below.");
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
            System.out.printf(Locale.ROOT, "Synthetic-trained V8 model (cutoff %.4f), scored logins, whole data set:%n", v8Cutoff);
            ranking("V8 behaviour model", v8);
            System.out.printf(Locale.ROOT, "Base model iforest-v2 / trusted-device iforest, NORMAL sampled 1 in %d:%n",
                    BASE_MODEL_SAMPLE);
            ranking("base isolation forest", base);
            attacks.print();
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

    /** The shipped V10 fit (training rows and cutoffs) as rebuilt from the data set. */
    public static Fit shippedFit(Path zip) throws IOException {
        return fit(new Replay().run(zip).samples);
    }

    /** A V10 fit and its step-up cutoff, taken from the fitted normal logins' pool that the rules would allow. */
    public record Fit(RbaLoginRiskModel model, double stepUp, double notifyCutoff, double singleMismatch, List<String> csv) {
        boolean flags(Sample s) {
            return model.score(s.v10()) >= stepUp;
        }
    }

    /** Fits V10 on every takeover in the pool and TRAINING_NORMALS of its normal logins (fixed seed). */
    static Fit fit(List<Sample> pool) throws IOException {
        var normals = new ArrayList<>(pool.stream().filter(s -> s.group() == Group.NORMAL).toList());
        java.util.Collections.shuffle(normals, new java.util.Random(2026120801L));
        var lines = new ArrayList<String>();
        lines.add("label,failures,log_interval,new_ip,new_ua,untrusted,hour_freq,device_freq,behavior_missing,"
                + "other_accounts,new_country,history");
        pool.stream().filter(s -> s.group() == Group.TAKEOVER).forEach(s -> lines.add(RbaLoginRiskModel.csvRow(1, s.v10())));
        normals.subList(0, Math.min(TRAINING_NORMALS, normals.size()))
                .forEach(s -> lines.add(RbaLoginRiskModel.csvRow(0, s.v10())));
        // Fitted from the rounded CSV values, so a shipped file gives exactly this model.
        var model = RbaLoginRiskModel.fitCsv(new java.io.ByteArrayInputStream(
                String.join("\n", lines).getBytes(StandardCharsets.UTF_8)));
        double[] allowed = sorted(pool.stream().filter(s -> s.group() == Group.NORMAL && s.allowedWithoutMl())
                .map(s -> model.score(s.v10())).toList());
        return new Fit(model, quantile(allowed, 1 - STEP_UP_SHARE), quantile(allowed, 1 - NOTIFY_SHARE),
                quantile(allowed, 1 - SINGLE_MISMATCH_SHARE), lines);
    }

    /**
     * V10 against the synthetic-trained V8. Main numbers: user-grouped cross-validation, so every takeover is scored
     * by a model that never saw its account. Time check: trained before SPLIT_MS, tested after. ML only changes
     * logins the rules and network would allow, so the system rows count those.
     */
    static void evaluateV10(List<Sample> samples, Path export) throws IOException {
        Fit shipped = fit(samples);
        if (export != null) java.nio.file.Files.write(export, shipped.csv());
        System.out.printf(Locale.ROOT, "%nV10 (shipped: all %d takeovers with history + %,d normal logins). Cutoffs from "
                        + "the sampled normal logins the rules would allow: step-up %.17g, notify %.17g, single "
                        + "mismatch %.17g%n", samples.stream().filter(s -> s.group() == Group.TAKEOVER).count(),
                TRAINING_NORMALS, shipped.stepUp(), shipped.notifyCutoff(), shipped.singleMismatch());

        var outOfFold = new HashMap<Sample, Double>();
        var flagged = new java.util.HashSet<Sample>();
        for (int fold = 0; fold < FOLDS; fold++) {
            int k = fold;
            Fit f = fit(samples.stream().filter(s -> s.fold() != k).toList());
            for (Sample s : samples) {
                if (s.fold() != k) continue;
                outOfFold.put(s, f.model().score(s.v10()));
                if (f.flags(s)) flagged.add(s);
            }
        }
        report(String.format(Locale.ROOT, "%d-fold cross-validation by user, all periods", FOLDS), samples,
                outOfFold::get, flagged::contains);

        var before = samples.stream().filter(s -> s.at() < SPLIT_MS).toList();
        var after = samples.stream().filter(s -> s.at() >= SPLIT_MS).toList();
        Fit early = fit(before);
        report("time check: trained before " + LocalDateTime.ofEpochSecond(SPLIT_MS / 1000, 0, ZoneOffset.UTC)
                .toLocalDate() + " (" + before.stream().filter(s -> s.group() == Group.TAKEOVER).count()
                + " takeovers), tested after", after, s -> early.model().score(s.v10()), early::flags);
        System.out.println("Takeovers with history by month: " + byMonth(samples));
    }

    private static void report(String title, List<Sample> test, java.util.function.ToDoubleFunction<Sample> v10,
                               java.util.function.Predicate<Sample> v10Flags) {
        System.out.println(title + ":");
        for (Group g : List.of(Group.TAKEOVER, Group.ATTACK_IP)) {
            var allowed = test.stream().filter(Sample::allowedWithoutMl).toList();
            System.out.printf(Locale.ROOT, "  AUC %-10s all: V8 %s  V10 %s | rules would allow: V8 %s  V10 %s%n", g,
                    aucText(test, g, Sample::v8), aucText(test, g, v10),
                    aucText(allowed, g, Sample::v8), aucText(allowed, g, v10));
        }
        double v8Cut = Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_CUTOFF);
        System.out.println("  logins with history still allowed: no ML / with V8 / with V10 (V10 step-ups of the allowed)");
        for (Group g : Group.values()) {
            var group = test.stream().filter(s -> s.group() == g).toList();
            long none = group.stream().filter(Sample::allowedWithoutMl).count();
            long v8 = group.stream().filter(s -> s.allowedWithoutMl() && !(s.v8() >= v8Cut)).count();
            long v10Allowed = group.stream().filter(s -> s.allowedWithoutMl() && !v10Flags.test(s)).count();
            System.out.printf(Locale.ROOT, "    %-10s n=%,9d  %5.1f%% / %5.1f%% / %5.1f%%  (%d of %d, %.1f%%)%n", g,
                    group.size(), pct(none, group.size()), pct(v8, group.size()), pct(v10Allowed, group.size()),
                    none - v10Allowed, none, pct(none - v10Allowed, none));
        }
    }

    private static String aucText(List<Sample> samples, Group positive,
                                  java.util.function.ToDoubleFunction<Sample> score) {
        double[] p = sorted(samples.stream().filter(s -> s.group() == positive)
                .mapToDouble(score).filter(Double::isFinite).boxed().toList());
        double[] n = sorted(samples.stream().filter(s -> s.group() == Group.NORMAL)
                .mapToDouble(score).filter(Double::isFinite).boxed().toList());
        if (p.length == 0 || n.length == 0) return "n/a";
        return String.format(Locale.ROOT, "%.3f (n=%d)", auc(p, n), p.length);
    }

    private static double quantile(double[] sortedValues, double q) {
        return sortedValues[(int) Math.min(sortedValues.length - 1, Math.floor(q * sortedValues.length))];
    }

    private static String byMonth(List<Sample> samples) {
        var months = new java.util.TreeMap<String, Integer>();
        for (Sample s : samples) {
            if (s.group() != Group.TAKEOVER) continue;
            months.merge(LocalDateTime.ofEpochSecond(s.at() / 1000, 0, ZoneOffset.UTC).toString().substring(0, 7), 1,
                    Integer::sum);
        }
        return months.toString();
    }

    /**
     * SIMULATED ATTACKS on real accounts: at one in {@link #ATTACK_EVERY} normal logins with history, each attacker
     * model of Wiefling et al. (after Freeman et al.) logs in with the stolen password at a random moment since the
     * account's previous attempt, judged against the real history:
     * naive = an IP of a random ISP somewhere in the world (uniform country, random IP seen there) with a popular user
     * agent (drawn from recent logins, so by popularity); VPN = knows the victim's country and uses a known attack IP
     * there (any IP seen there when none), popular user agent; targeted = VPN plus the victim's latest confirmed user
     * agent. Attacker behaviour is an assumption, so these numbers evaluate only: nothing is trained on them.
     *
     * The data set has no keystrokes, so the typing-rhythm check is added with the rates measured on the CMU
     * benchmark across days ({@link MlCmuKeystrokeEvaluation}, split-half): an owner is flagged 4.9% of the time, an
     * attacker who just learned the password 78.2%, one who practised it 66.6%, each drawn independently of the other
     * checks. As in TypingRhythmPolicy, it only applies to accounts with {@value TypingRhythmPolicy#MIN_HISTORY}
     * confirmed logins (all-time here; the data set has no password changes).
     */
    static final class AttackSimulation {
        enum Attacker { NAIVE, VPN, TARGETED }

        private static final int POOL = 2_000, UA_RING = 100_000;
        static final double TYPING_OWNER = MlStepUpCalibration.CMU_TYPING_RATES[0],
                TYPING_NEWCOMER = MlStepUpCalibration.CMU_TYPING_RATES[1], TYPING_PRACTICED = .666;
        final java.util.SplittableRandom random = new java.util.SplittableRandom(2026120802L);
        private final Map<Integer, int[]> ips = new HashMap<>(), attackIps = new HashMap<>();
        private final Map<Integer, long[]> ipSeen = new HashMap<>(), attackSeen = new HashMap<>();
        private final List<Integer> countries = new ArrayList<>();
        private final int[] uaRing = new int[UA_RING];
        private long uaCount;
        private final Map<Attacker, long[]> outcomes = new EnumMap<>(Attacker.class);
        // per attacker: attacks, challenged, challenged without a device cookie, V10 flags, V8 flags, fallbacks,
        // typing available, challenged with typing (newcomer), challenged with typing (practised)
        private final Map<Attacker, long[]> stats = new EnumMap<>(Attacker.class);
        // victims' own logins at the same moments: n, challenged, V10 flags, typing available, challenged with typing
        private final long[] owners = new long[5];

        AttackSimulation(Results results) {
            results.attacks = this;
            for (Attacker a : Attacker.values()) {
                outcomes.put(a, new long[Outcome.values().length]);
                stats.put(a, new long[9]);
            }
        }

        void observe(int ip, int country, int ua, boolean attackIp, boolean success) {
            if (!ips.containsKey(country)) countries.add(country);
            add(ips, ipSeen, country, ip);
            if (attackIp) add(attackIps, attackSeen, country, ip);
            if (success) uaRing[(int) (uaCount++ % UA_RING)] = ua;
        }

        private void add(Map<Integer, int[]> pools, Map<Integer, long[]> seen, int country, int ip) {
            int[] pool = pools.computeIfAbsent(country, key -> new int[POOL]);
            long n = seen.computeIfAbsent(country, key -> new long[1])[0]++;
            if (n < POOL) pool[(int) n] = ip;
            else {
                long slot = random.nextLong(n + 1);
                if (slot < POOL) pool[(int) slot] = ip;
            }
        }

        private int draw(Map<Integer, int[]> pools, Map<Integer, long[]> seen, int country) {
            return pools.get(country)[random.nextInt((int) Math.min(POOL, seen.get(country)[0]))];
        }

        private int popularAgent() {
            return uaRing[random.nextInt((int) Math.min(UA_RING, uaCount))];
        }

        void simulate(Replay replay, Account account, long user, long at, int victimCountry, Replay.Verdict owner) {
            owners[0]++;
            if (owner.first() != Outcome.ALLOW) owners[1]++;
            if (Boolean.TRUE.equals(replay.policy.requiresStepUp(owner.ml()))) owners[2]++;
            long history = account.confirmedCount;
            boolean typing = history >= TypingRhythmPolicy.EARLY_HISTORY;
            if (typing) owners[3]++;
            if (owner.first() != Outcome.ALLOW || random.nextDouble() < typingRate(history, Option.BOTH, true, false)) {
                owners[4]++;
            }
            long from = account.lastAttemptMs;
            for (Attacker attacker : Attacker.values()) {
                long when = from + (long) (random.nextDouble() * Math.max(1, at - from));
                int hourBucket = LocalDateTime.ofEpochSecond(when / 1000, 0, ZoneOffset.UTC).getHour() / HOURS_PER_BUCKET;
                long[] stat = stats.get(attacker);
                int country, ip, ua;
                if (attacker == Attacker.NAIVE) {
                    country = countries.get(random.nextInt(countries.size()));
                    ip = draw(ips, ipSeen, country);
                } else {
                    country = victimCountry;
                    if (attackIps.containsKey(country)) {
                        ip = draw(attackIps, attackSeen, country);
                    } else {
                        ip = draw(ips, ipSeen, country);
                        stat[5]++;
                    }
                }
                ua = attacker == Attacker.TARGETED ? account.lastConfirmedUa : popularAgent();
                var verdict = replay.judge(account, user, when, ip, country, ua, hourBucket, null);
                var noCookie = replay.judge(account, user, when, ip, country, ua, hourBucket, false);
                if (attacker == Attacker.TARGETED) compareOptions(account.confirmedCount, owner, verdict);
                outcomes.get(attacker)[verdict.first().ordinal()]++;
                stat[0]++;
                if (verdict.first() != Outcome.ALLOW) stat[1]++;
                if (noCookie.first() != Outcome.ALLOW) stat[2]++;
                if (Boolean.TRUE.equals(replay.policy.requiresStepUp(verdict.ml()))) stat[3]++;
                if (Replay.scored(verdict.v8()) >= Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_CUTOFF)) stat[4]++;
                boolean challenged = verdict.first() != Outcome.ALLOW;
                if (typing) stat[6]++;
                boolean newcomerCaught = challenged
                        || random.nextDouble() < typingRate(history, Option.BOTH, false, false);
                if (newcomerCaught) stat[7]++;
                if (challenged || random.nextDouble() < typingRate(history, Option.BOTH, false, true)) stat[8]++;
                if (attacker == Attacker.TARGETED) {
                    int young = history < YoungAccountPolicy.CONFIRMED_LOGINS ? 0 : 2;
                    byAge[young]++;
                    if (newcomerCaught) byAge[young + 1]++;
                }
                if (typing) {
                    long[] c = typedOnly.computeIfAbsent(attacker, key -> new long[3]);
                    c[0]++;
                    if (challenged || random.nextDouble() < typingRate(history, Option.BOTH, false, false)) c[1]++;
                    if (challenged || random.nextDouble() < typingRate(history, Option.BOTH, false, true)) c[2]++;
                }
            }
        }

        void print() {
            System.out.printf(Locale.ROOT, "%nSIMULATED ATTACKS (assumed attacker behaviour, evaluation only) on %,d real "
                    + "account moments; the owners' own logins there: %.1f%% challenged, %.1f%% flagged by V10.%n",
                    owners[0], pct(owners[1], owners[0]), pct(owners[2], owners[0]));
            System.out.printf(Locale.ROOT, "%-9s %8s %10s %10s %10s %10s", "attacker", "attacks", "challenged",
                    "no cookie", "V10 flag", "V8 flag");
            for (Outcome o : Outcome.values()) if (o != Outcome.NO_HISTORY) System.out.printf(Locale.ROOT, " %16s", o);
            System.out.println();
            for (Attacker a : Attacker.values()) {
                long[] s = stats.get(a), c = outcomes.get(a);
                System.out.printf(Locale.ROOT, "%-9s %8d %9.1f%% %9.1f%% %9.1f%% %9.1f%%", a, s[0], pct(s[1], s[0]),
                        pct(s[2], s[0]), pct(s[3], s[0]), pct(s[4], s[0]));
                for (Outcome o : Outcome.values()) {
                    if (o != Outcome.NO_HISTORY) System.out.printf(Locale.ROOT, " %8d (%5.1f%%)", c[o.ordinal()],
                            pct(c[o.ordinal()], s[0]));
                }
                System.out.println();
            }
            System.out.printf(Locale.ROOT, "(challenged: device = user agent seen before, so a copied user agent counts "
                    + "as trusted; no cookie: the attacker lacks the email-verified device cookie, as in the web "
                    + "service. V10/V8 flag: score at the step-up cutoff, whatever the rules say. VPN/targeted without "
                    + "a known attack IP in the victim's country: %d/%d.)%n",
                    stats.get(Attacker.VPN)[5], stats.get(Attacker.TARGETED)[5]);
            System.out.printf(Locale.ROOT, "DEPLOYED SYSTEM with the typing-rhythm check (CMU rates per history size, "
                    + "from %d logins; applies to %.1f%% of these accounts), same device assumption as 'challenged':%n",
                    TypingRhythmPolicy.EARLY_HISTORY, pct(owners[3], owners[0]));
            System.out.printf(Locale.ROOT, "  owners' own logins challenged: %.1f%% (was %.1f%%)%n",
                    pct(owners[4], owners[0]), pct(owners[1], owners[0]));
            for (Attacker a : Attacker.values()) {
                long[] s = stats.get(a);
                System.out.printf(Locale.ROOT, "  %-9s challenged: %5.1f%% without typing -> %5.1f%% (just learned the "
                        + "password) / %5.1f%% (practised)%n", a, pct(s[1], s[0]), pct(s[7], s[0]), pct(s[8], s[0]));
            }
            System.out.printf(Locale.ROOT, "  TARGETED on accounts where typing applies: %5.1f%% / %5.1f%%%n",
                    typedShare(Attacker.TARGETED, true), typedShare(Attacker.TARGETED, false));
            System.out.printf(Locale.ROOT, "  TARGETED, just learned, by account age: fewer than %d confirmed logins "
                    + "%5.1f%% (%d of %d), older %5.1f%% (%d of %d)%n", YoungAccountPolicy.CONFIRMED_LOGINS,
                    pct(byAge[1], byAge[0]), byAge[1], byAge[0], pct(byAge[3], byAge[2]), byAge[3], byAge[2]);
            printOptions();
        }

        private final Map<Attacker, long[]> typedOnly = new EnumMap<>(Attacker.class);
        // targeted attackers, deployed system with typing (just learned): young n, caught, older n, caught
        private final long[] byAge = new long[4];

        /**
         * Options for accounts with fewer than MIN_HISTORY confirmed logins, compared on the same draws and judged
         * without the young-account rule (Verdict.before), which the options model themselves:
         * CURRENT = typing from MIN_HISTORY logins; EARLY_TYPING = typing from 5 logins with a cutoff per history size
         * that keeps owner flags at 5% (rates measured on CMU across days, split-half); NEW_IP = additionally step up
         * any new IP while the account has fewer than MIN_HISTORY confirmed logins; BOTH = the two together, which
         * is what the web service does by default (TypingRhythmPolicy.EARLY_CUTOFFS, YoungAccountPolicy).
         */
        enum Option { CURRENT, EARLY_TYPING, NEW_IP, BOTH }

        // MlCmuKeystrokeEvaluation.historySweep, k = 5..9 samples of history: just learned / practised flagged
        static final double[] EARLY_NEWCOMER = {.410, .417, .491, .586, .627};
        static final double[] EARLY_PRACTISED = {.372, .361, .434, .509, .547};
        static final int EARLY_TYPING_FROM = 5;
        // per option: owners challenged; targeted attackers (just learned, practised) challenged; then by young/old
        private final long[][] options = new long[Option.values().length][3];
        private long optionOwners, optionAttacks, youngOwners, youngOwnersNewIp;

        private static double typingRate(long history, Option option, boolean owner, boolean practised) {
            boolean early = option == Option.EARLY_TYPING || option == Option.BOTH;
            if (history >= TypingRhythmPolicy.MIN_HISTORY) {
                return owner ? TYPING_OWNER : practised ? TYPING_PRACTICED : TYPING_NEWCOMER;
            }
            if (!early || history < EARLY_TYPING_FROM) return 0;
            int i = (int) history - EARLY_TYPING_FROM;
            return owner ? TYPING_OWNER : practised ? EARLY_PRACTISED[i] : EARLY_NEWCOMER[i];
        }

        private static boolean newIpRule(long history, Option option, Replay.Verdict verdict) {
            return (option == Option.NEW_IP || option == Option.BOTH) && history < TypingRhythmPolicy.MIN_HISTORY
                    && Boolean.TRUE.equals(verdict.features().newIp());
        }

        void compareOptions(long history, Replay.Verdict owner, Replay.Verdict targeted) {
            double ownerDraw = random.nextDouble(), newcomerDraw = random.nextDouble(),
                    practisedDraw = random.nextDouble();
            optionOwners++;
            optionAttacks++;
            if (history < TypingRhythmPolicy.MIN_HISTORY) {
                youngOwners++;
                if (Boolean.TRUE.equals(owner.features().newIp())) youngOwnersNewIp++;
            }
            for (Option option : Option.values()) {
                long[] c = options[option.ordinal()];
                if (owner.before() != Outcome.ALLOW || newIpRule(history, option, owner)
                        || ownerDraw < typingRate(history, option, true, false)) c[0]++;
                boolean caught = targeted.before() != Outcome.ALLOW || newIpRule(history, option, targeted);
                if (caught || newcomerDraw < typingRate(history, option, false, false)) c[1]++;
                if (caught || practisedDraw < typingRate(history, option, false, true)) c[2]++;
            }
        }

        void printOptions() {
            System.out.printf(Locale.ROOT, "Options for accounts with fewer than %d confirmed logins (%.1f%% of these "
                    + "moments; %.1f%% of their owners' logins come from a new IP), worst-case device assumption:%n",
                    TypingRhythmPolicy.MIN_HISTORY, pct(youngOwners, optionOwners), pct(youngOwnersNewIp, youngOwners));
            System.out.printf(Locale.ROOT, "  %-13s %16s %26s %22s%n", "option", "owners challenged",
                    "targeted, just learned", "targeted, practised");
            for (Option option : Option.values()) {
                long[] c = options[option.ordinal()];
                System.out.printf(Locale.ROOT, "  %-13s %15.1f%% %25.1f%% %21.1f%%%n", option, pct(c[0], optionOwners),
                        pct(c[1], optionAttacks), pct(c[2], optionAttacks));
            }
        }

        private double typedShare(Attacker attacker, boolean newcomer) {
            long[] c = typedOnly.get(attacker);
            return c == null ? Double.NaN : pct(newcomer ? c[1] : c[2], c[0]);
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

    /**
     * The isolation forests the web scored before the labeled models (iforest-v2 on synthetic-v2, iforest-v3 with
     * the trusted-device flag). The web no longer computes them; they are rebuilt here only for the comparison.
     */
    record Forests(IsolationForestModel base, IsolationForestModel device) {
        static Forests load() {
            try (var input = MlRbaEvaluation.class.getResourceAsStream("/ml/synthetic-v2/train.csv")) {
                if (input == null) throw new IllegalStateException("ml/synthetic-v2/train.csv not on the classpath");
                var rows = MlTrainingEvaluation.parse(input.readAllBytes(), "train", "synthetic-v2");
                return new Forests(MlTrainingEvaluation.fitTrainingRows(rows), TrustedDeviceFeatureModel.fit(rows));
            } catch (IOException exception) {
                throw new java.io.UncheckedIOException(exception);
            }
        }

        /** The score the web stored for this login, or NaN when it lacked the history to score it. */
        double score(LoginFeaturesResponse features) {
            Boolean trusted = features.trustedDevice();
            return LoginFeatureVector.from(features)
                    .map(v -> trusted != null ? device.score(TrustedDeviceFeatureModel.vector(v, trusted)) : base.score(v))
                    .orElse(Double.NaN);
        }
    }

    static final class Replay {
        private final Map<Long, Account> accounts = new HashMap<>(8_000_000);
        private final Map<Integer, Map<Long, Integer>> ipFailures = new HashMap<>();
        private final ArrayDeque<long[]> failureQueue = new ArrayDeque<>(); // time, ip hash, user
        private final LoginMlScorer scorer = new LoginMlScorer();
        private final Forests forests = Forests.load();
        final MlStepUpPolicy policy = new MlStepUpPolicy(true,
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_CUTOFF), Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_NOTIFY_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_NOTIFY_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_SINGLE_MISMATCH_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_SINGLE_MISMATCH_CUTOFF));
        private final RuleDetectionService rules = new RuleDetectionService(null);
        private final YoungAccountPolicy youngAccount = new YoungAccountPolicy(true);
        private final Results results = new Results();
        private final AttackSimulation attacks = new AttackSimulation(results);
        private long normalSeen, sampled;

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
            attacks.observe(ip, country, ua, attackIp, success);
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
                account.lastConfirmedUa = ua;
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

        /** The deployed verdict on one login, computed from the account's history before it. */
        record Verdict(LoginFeaturesResponse features, long otherAccounts, boolean newCountry, boolean trusted,
                       LoginMlScorer.Assessment v8, LoginMlScorer.Assessment ml, boolean allowedWithoutMl,
                       Outcome first, Outcome before) {
        }

        /**
         * Judges a login the way the web service would. trustedOverride replaces the user-agent proxy for the device
         * cookie (null: trusted when the user agent was seen in a confirmed login).
         */
        private Verdict judge(Account account, long user, long at, int ip, int country, int ua, int hourBucket,
                              Boolean trustedOverride) {
            boolean history = account.confirmedCount > 0;
            Long sincePrevious = account.lastAttemptMs == Long.MIN_VALUE ? null
                    : Math.max(0, (at - account.lastAttemptMs) / 1000);
            Boolean newIp = history ? !account.ips.contains(ip) : null;
            Boolean newUa = history ? !account.agents.contains(ua) : null;
            boolean trusted = trustedOverride != null ? trustedOverride : history && account.agents.contains(ua);
            var features = new LoginFeaturesResponse(null, LocalDateTime.ofEpochSecond(at / 1000, 0, ZoneOffset.UTC),
                    account.failures.size(), sincePrevious, account.confirmedCount, history, newIp, newUa, trusted,
                    behavior(account, at, hourBucket, ua, trusted));
            if (!history) return new Verdict(features, 0, false, false, null, null, false, Outcome.NO_HISTORY,
                    Outcome.NO_HISTORY);
            var users = ipFailures.get(ip);
            long otherAccounts = users == null ? 0 : users.size() - (users.containsKey(user) ? 1 : 0);
            boolean newCountry = !account.countries.contains(country);

            LoginMlScorer.Assessment v8 = scorer.assessBehavior(features, otherAccounts, 0L);
            LoginMlScorer.Assessment ml = scorer.assessBehavior(features, otherAccounts, 0L, null, null, newCountry);
            Boolean mlStepUp = policy.requiresStepUp(ml);
            var network = new NetworkSignalService.Assessment(null, newCountry, null, false, null, List.of());
            RuleDetectionResponse decision = rules.evaluate(features, null, mlStepUp, null, null, network, null,
                    youngAccount.newIpOnYoungAccount(features));
            boolean allowedWithoutMl = "ALLOW".equals(
                    rules.evaluate(features, null, false, null, null, network, null).recommendedAction());
            Outcome first;
            if ("RESTRICT_ACCESS".equals(decision.recommendedAction())) first = Outcome.BLOCK;
            else if (decision.riskScore() >= 30 && features.failedAttemptsLast10Minutes() >= 3) first = Outcome.FAILURES;
            else if (decision.riskScore() >= 30) first = Outcome.NEW_IP_AND_UA;
            else if (!trusted) first = Outcome.UNTRUSTED_DEVICE;
            else if (newCountry) first = Outcome.NEW_COUNTRY;
            else if (Boolean.TRUE.equals(mlStepUp)) first = Outcome.ML;
            else if (Boolean.TRUE.equals(youngAccount.newIpOnYoungAccount(features))) first = Outcome.YOUNG_ACCOUNT;
            else first = Outcome.ALLOW;
            if (first == Outcome.ALLOW != "ALLOW".equals(decision.recommendedAction())) {
                throw new IllegalStateException("Outcome mapping disagrees with RuleDetectionService");
            }
            return new Verdict(features, otherAccounts, newCountry, trusted, v8, ml, allowedWithoutMl, first,
                    first == Outcome.YOUNG_ACCOUNT ? Outcome.ALLOW : first);
        }

        private void evaluate(Group group, Account account, long user, long at, int ip, int country, int ua,
                              int hourBucket) {
            long[] outcome = results.outcomes.get(group);
            Verdict verdict = judge(account, user, at, ip, country, ua, hourBucket, null);
            outcome[verdict.first().ordinal()]++;
            if (verdict.first() == Outcome.NO_HISTORY) return;
            var features = verdict.features();
            if (group == Group.NORMAL && attacks.random.nextInt(ATTACK_EVERY) == 0) {
                attacks.simulate(this, account, user, at, country, verdict);
            }
            if (group == Group.TAKEOVER || sampled++ % SAMPLE_EVERY == 0) {
                var row = RbaLoginRiskModel.vector(features, verdict.otherAccounts(), verdict.newCountry());
                if (row.isPresent()) {
                    results.samples.add(new Sample(at, user, group, verdict.allowedWithoutMl(),
                            scored(verdict.v8()), row.get()));
                }
            }
            if (results.deployedVersion == null) results.deployedVersion = verdict.ml().modelVersion();

            long[] signal = results.signals.get(group);
            if (features.newIp()) signal[0]++;
            if (features.newUserAgent()) signal[1]++;
            if (verdict.newCountry()) signal[2]++;
            if (!account.failures.isEmpty()) signal[3]++;
            if (verdict.v8().status() == LoginMlScorer.Status.SCORED) {
                signal[4]++;
                results.v8.get(group).add(verdict.v8().score());
            }
            if (group != Group.NORMAL || normalSeen++ % BASE_MODEL_SAMPLE == 0) {
                double base = forests.score(features);
                if (Double.isFinite(base)) results.base.get(group).add(base);
            }
            if (verdict.first() == Outcome.ALLOW && !account.failures.isEmpty()) results.failureVariant.get(group)[0]++;
        }

        static double scored(LoginMlScorer.Assessment assessment) {
            return assessment != null && assessment.status() == LoginMlScorer.Status.SCORED
                    ? assessment.score() : Double.NaN;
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
