package com.example.login_detection.ml;

import com.example.login_detection.service.TypingRhythm;
import com.example.login_detection.service.TypingRhythmPolicy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;
import java.util.function.BiFunction;

/**
 * REAL DATA: the typing-rhythm check on the CMU keystroke benchmark (Killourhy and Maxion, "Comparing
 * Anomaly-Detection Algorithms for Keystroke Dynamics", DSN 2009): 51 people typed ".tie5Roanl" 400 times each over
 * 8 sessions on different days. Download DSL-StrongPasswordData.csv from https://www.cs.cmu.edu/~keystroke/
 * (not bundled here).
 *
 * 1. Replication of the paper's protocol with its 31 features, to check the scaled Manhattan code against the
 *    published mean equal error rate of 0.096.
 * 2. The app's conditions across days, which is how real logins happen: the browser's dwell and flight times only
 *    (Return not used, Shift ignored), resampled to TypingRhythm's 16 features. History = the first 3 reps of
 *    every earlier session; owner test = the first 3 reps of sessions 5-8; attackers = the other subjects' first 5
 *    reps (just learned the password) and reps 201-205 (practiced). {@link #calibrate} sets
 *    TypingRhythmPolicy.CUTOFF for 5% owner flags; the split-half rows calibrate on one half of the subjects and
 *    measure on the other, so they are not tuned on the people they report.
 */
public final class MlCmuKeystrokeEvaluation {
    private static final String[] KEYS = {"period", "t", "i", "e", "five", "Shift.r", "o", "a", "n", "l"};
    private static final int REPS = 400, SESSION = 50;
    static final double OWNER_FLAG_TARGET = .05;

    private MlCmuKeystrokeEvaluation() {
    }

    record Rep(double[] paperFeatures, double[] appFeatures) {
    }

    /** Scores of one subject's owner logins and of attackers against that subject's histories. */
    record Scores(List<Double> owner, List<Double> newcomer, List<Double> practiced) {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 1) throw new IllegalArgumentException("Usage: MlCmuKeystrokeEvaluation <DSL-StrongPasswordData.csv>");
        Map<String, List<Rep>> subjects = load(Path.of(args[0]));
        System.out.printf(Locale.ROOT, "REAL DATA: CMU keystroke benchmark, %d subjects x %d reps of \".tie5Roanl\".%n",
                subjects.size(), REPS);
        replication(subjects);

        System.out.printf(Locale.ROOT, "%n2. App conditions across days (owner flag target %.0f%%)%n", 100 * OWNER_FLAG_TARGET);
        var deployed = acrossDays(subjects, TypingRhythm::score);
        var previous = acrossDays(subjects, TypingRhythm::distance);
        double cutoff = cutoff(pool(deployed.values(), Scores::owner));
        System.out.printf(Locale.ROOT, "   calibrated cutoff (all subjects) = %.17g; deployed TypingRhythmPolicy.CUTOFF = %.17g%n",
                cutoff, TypingRhythmPolicy.CUTOFF);
        splitHalf("score (deployed: scaled Manhattan + outlier count, self-normalised)", deployed);
        splitHalf("scaled Manhattan alone (previous)", previous);
        System.out.println("   trade-off for the deployed score (cutoff: owner / just learned / practiced flagged):");
        double[] owner = pool(deployed.values(), Scores::owner), newcomer = pool(deployed.values(), Scores::newcomer),
                practiced = pool(deployed.values(), Scores::practiced);
        for (double c : new double[] {cutoff * .7, cutoff * .85, cutoff, cutoff * 1.25, cutoff * 1.5, cutoff * 2}) {
            System.out.printf(Locale.ROOT, "     %.3f: %5.1f%% / %5.1f%% / %5.1f%%%n", c, 100 * above(owner, c),
                    100 * above(newcomer, c), 100 * above(practiced, c));
        }
        historySweep(subjects);
        System.out.println("Limits: one password, 51 lab typists, 8 sessions; real users type their own passwords on "
                + "varied keyboards.");
    }

    /**
     * 3. Short histories: the first k samples in time order (3 per session) as history, owner test = the first 3 reps of
     * every later session, attackers as above. Each k gets its own cutoff for OWNER_FLAG_TARGET; split-half as above.
     * {@link #calibrateEarly} sets TypingRhythmPolicy.EARLY_CUTOFFS from all subjects.
     */
    static void historySweep(Map<String, List<Rep>> subjects) {
        System.out.printf(Locale.ROOT, "%n3. Short histories, cutoff per history size (split-half: owner / just learned / "
                + "practised flagged; cutoff from all subjects)%n");
        var names = new ArrayList<>(subjects.keySet());
        for (int k : new int[] {3, 4, 5, 6, 7, 8, 9, 10, 12}) {
            var scores = shortHistory(subjects, k);
            double[] rates = new double[3];
            for (int half = 0; half < 2; half++) {
                var calibration = new ArrayList<Scores>();
                var test = new ArrayList<Scores>();
                for (int i = 0; i < names.size(); i++) (i % 2 == half ? calibration : test).add(scores.get(names.get(i)));
                double c = cutoff(pool(calibration, Scores::owner));
                rates[0] += above(pool(test, Scores::owner), c) / 2;
                rates[1] += above(pool(test, Scores::newcomer), c) / 2;
                rates[2] += above(pool(test, Scores::practiced), c) / 2;
            }
            System.out.printf(Locale.ROOT, "   k=%2d: %5.1f%% / %5.1f%% / %5.1f%%   cutoff %.17g%n", k, 100 * rates[0],
                    100 * rates[1], 100 * rates[2], cutoff(pool(scores.values(), Scores::owner)));
        }
    }

    /** Cutoffs for histories of TypingRhythmPolicy.EARLY_HISTORY to MIN_HISTORY - 1 samples, in that order. */
    public static double[] calibrateEarly(Path data) throws IOException {
        var subjects = load(data);
        double[] cutoffs = new double[TypingRhythmPolicy.MIN_HISTORY - TypingRhythmPolicy.EARLY_HISTORY];
        for (int i = 0; i < cutoffs.length; i++) {
            cutoffs[i] = cutoff(pool(shortHistory(subjects, TypingRhythmPolicy.EARLY_HISTORY + i).values(),
                    Scores::owner));
        }
        return cutoffs;
    }

    private static Map<String, Scores> shortHistory(Map<String, List<Rep>> subjects, int k) {
        var result = new LinkedHashMap<String, Scores>();
        for (var subject : subjects.entrySet()) {
            var reps = subject.getValue();
            var history = new ArrayList<double[]>();
            for (int session = 0; session < 8 && history.size() < k; session++) {
                for (int r = 0; r < 3 && history.size() < k; r++) {
                    double[] f = reps.get(SESSION * session + r).appFeatures();
                    if (f != null) history.add(f);
                }
            }
            var s = new Scores(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
            for (int session = (k + 2) / 3; session < 8; session++) {
                for (int r = 0; r < 3; r++) {
                    double[] f = reps.get(SESSION * session + r).appFeatures();
                    if (f != null) s.owner().add(TypingRhythm.score(f, history));
                }
            }
            for (var other : subjects.entrySet()) {
                if (other.getKey().equals(subject.getKey())) continue;
                for (int r = 0; r < 5; r++) {
                    double[] fresh = other.getValue().get(r).appFeatures();
                    double[] trained = other.getValue().get(200 + r).appFeatures();
                    if (fresh != null) s.newcomer().add(TypingRhythm.score(fresh, history));
                    if (trained != null) s.practiced().add(TypingRhythm.score(trained, history));
                }
            }
            result.put(subject.getKey(), s);
        }
        return result;
    }

    /** The cutoff for TypingRhythmPolicy: OWNER_FLAG_TARGET of owners' logins on a later day score above it. */
    public static double calibrate(Path data) throws IOException {
        return cutoff(pool(acrossDays(load(data), TypingRhythm::score).values(), Scores::owner));
    }

    static Map<String, List<Rep>> load(Path path) throws IOException {
        List<String> lines = Files.readAllLines(path);
        String[] header = lines.get(0).split(",");
        var column = new LinkedHashMap<String, Integer>();
        for (int i = 0; i < header.length; i++) column.put(header[i], i);
        var subjects = new LinkedHashMap<String, List<Rep>>();
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank()) continue;
            String[] cells = line.split(",");
            // Milliseconds, like the app, so TypingRhythm's 10 ms spread floor means the same thing.
            double[] paper = new double[header.length - 3];
            for (int i = 3; i < header.length; i++) paper[i - 3] = 1000 * Double.parseDouble(cells[i]);
            var dwell = new StringJoiner(",");
            var flight = new StringJoiner(",");
            for (int k = 0; k < KEYS.length; k++) {
                dwell.add(ms(cells[column.get("H." + KEYS[k])]));
                if (k > 0) flight.add(ms(cells[column.get("UD." + KEYS[k - 1] + "." + KEYS[k])]));
            }
            // Null when a gap exceeds the parser's 3 s limit: the app would have no sample for that login.
            double[] app = TypingRhythm.features(dwell + ";" + flight, KEYS.length);
            subjects.computeIfAbsent(cells[0], ignored -> new ArrayList<>()).add(new Rep(paper, app));
        }
        return subjects;
    }

    private static String ms(String seconds) {
        return String.valueOf(Math.round(Double.parseDouble(seconds) * 1000));
    }

    private static void replication(Map<String, List<Rep>> subjects) {
        var eers = new ArrayList<Double>();
        for (var subject : subjects.entrySet()) {
            var reps = subject.getValue();
            List<double[]> train = reps.subList(0, 200).stream().map(Rep::paperFeatures).toList();
            double[] genuine = reps.subList(200, REPS).stream()
                    .mapToDouble(rep -> TypingRhythm.distance(rep.paperFeatures(), train)).sorted().toArray();
            double[] impostor = subjects.entrySet().stream().filter(other -> !other.getKey().equals(subject.getKey()))
                    .flatMap(other -> other.getValue().subList(0, 5).stream())
                    .mapToDouble(rep -> TypingRhythm.distance(rep.paperFeatures(), train)).sorted().toArray();
            eers.add(MlTypingRhythmEvaluation.equalErrorRate(new MlTypingRhythmEvaluation.Scores(genuine, impostor)));
        }
        double mean = eers.stream().mapToDouble(Double::doubleValue).average().orElseThrow();
        double sd = Math.sqrt(eers.stream().mapToDouble(e -> (e - mean) * (e - mean)).sum() / (eers.size() - 1));
        System.out.printf(Locale.ROOT, "%n1. Replication (paper protocol, 31 features in ms, scaled Manhattan): mean EER "
                + "%.3f (sd %.3f); paper reports 0.096 (sd 0.069).%n", mean, sd);
    }

    private static Map<String, Scores> acrossDays(
            Map<String, List<Rep>> subjects, BiFunction<double[], List<double[]>, Double> score
    ) {
        var result = new LinkedHashMap<String, Scores>();
        for (var subject : subjects.entrySet()) {
            var reps = subject.getValue();
            var scores = new Scores(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
            for (int session = 4; session < 8; session++) {
                var history = new ArrayList<double[]>();
                for (int earlier = 0; earlier < session; earlier++) {
                    for (int r = 0; r < 3; r++) {
                        double[] f = reps.get(SESSION * earlier + r).appFeatures();
                        if (f != null) history.add(f);
                    }
                }
                if (history.size() < TypingRhythmPolicy.MIN_HISTORY) continue;
                for (int r = 0; r < 3; r++) {
                    double[] f = reps.get(SESSION * session + r).appFeatures();
                    if (f != null) scores.owner().add(score.apply(f, history));
                }
                if (session != 7) continue;
                for (var other : subjects.entrySet()) {
                    if (other.getKey().equals(subject.getKey())) continue;
                    for (int r = 0; r < 5; r++) {
                        double[] fresh = other.getValue().get(r).appFeatures();
                        double[] trained = other.getValue().get(200 + r).appFeatures();
                        if (fresh != null) scores.newcomer().add(score.apply(fresh, history));
                        if (trained != null) scores.practiced().add(score.apply(trained, history));
                    }
                }
            }
            result.put(subject.getKey(), scores);
        }
        return result;
    }

    private static void splitHalf(String name, Map<String, Scores> scores) {
        var names = new ArrayList<>(scores.keySet());
        double[] totals = new double[3];
        for (int half = 0; half < 2; half++) {
            var calibration = new ArrayList<Scores>();
            var evaluation = new ArrayList<Scores>();
            for (int s = 0; s < names.size(); s++) (s % 2 == half ? calibration : evaluation).add(scores.get(names.get(s)));
            double cut = cutoff(pool(calibration, Scores::owner));
            totals[0] += above(pool(evaluation, Scores::owner), cut) / 2;
            totals[1] += above(pool(evaluation, Scores::newcomer), cut) / 2;
            totals[2] += above(pool(evaluation, Scores::practiced), cut) / 2;
        }
        System.out.printf(Locale.ROOT, "   split-half, %s:%n     owner flagged %.1f%%, just learned the password %.1f%%, "
                + "practiced %.1f%%%n", name, 100 * totals[0], 100 * totals[1], 100 * totals[2]);
    }

    private static double[] pool(java.util.Collection<Scores> scores, java.util.function.Function<Scores, List<Double>> part) {
        return scores.stream().flatMap(s -> part.apply(s).stream()).mapToDouble(Double::doubleValue).sorted().toArray();
    }

    private static double cutoff(double[] sortedOwner) {
        return sortedOwner[(int) Math.ceil((1 - OWNER_FLAG_TARGET) * sortedOwner.length) - 1];
    }

    private static double above(double[] sorted, double cutoff) {
        return MlTypingRhythmEvaluation.above(sorted, cutoff);
    }
}
