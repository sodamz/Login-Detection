package com.example.login_detection.ml;

import com.example.login_detection.service.TypingRhythm;
import com.example.login_detection.service.TypingRhythmPolicy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;

/**
 * REAL DATA: the typing-rhythm check on the CMU keystroke benchmark (Killourhy and Maxion, "Comparing
 * Anomaly-Detection Algorithms for Keystroke Dynamics", DSN 2009): 51 people typed ".tie5Roanl" 400 times each over
 * 8 sessions. Download DSL-StrongPasswordData.csv from https://www.cs.cmu.edu/~keystroke/ (not bundled here).
 *
 * 1. Replication: the paper's protocol (train on reps 1-200, test on reps 201-400 and on the first 5 reps of each
 *    other subject) with the paper's 31 timing features, to check this scaled Manhattan code against their
 *    reported mean equal error rate of 0.096.
 * 2. The app's conditions: the browser's dwell and flight times only (no Return key, Shift ignored), resampled to
 *    TypingRhythm's 16 features, compared with the newest 20 earlier logins (sliding, as TypingRhythmPolicy does
 *    with confirmed logins), at TypingRhythmPolicy.CUTOFF.
 */
public final class MlCmuKeystrokeEvaluation {
    private static final String[] KEYS = {"period", "t", "i", "e", "five", "Shift.r", "o", "a", "n", "l"};
    private static final int REPS = 400;

    private MlCmuKeystrokeEvaluation() {
    }

    record Rep(double[] paperFeatures, String browserSample) {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 1) throw new IllegalArgumentException("Usage: MlCmuKeystrokeEvaluation <DSL-StrongPasswordData.csv>");
        Map<String, List<Rep>> subjects = load(Path.of(args[0]));
        System.out.printf(Locale.ROOT, "REAL DATA: CMU keystroke benchmark, %d subjects x %d reps of \".tie5Roanl\".%n",
                subjects.size(), REPS);
        replication(subjects);
        appConditions(subjects);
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
            double[] paper = new double[header.length - 3];
            // Milliseconds, like the app, so TypingRhythm's 10 ms spread floor means the same thing.
            for (int i = 3; i < header.length; i++) paper[i - 3] = 1000 * Double.parseDouble(cells[i]);
            var dwell = new StringJoiner(",");
            var flight = new StringJoiner(",");
            for (int k = 0; k < KEYS.length; k++) {
                dwell.add(ms(cells[column.get("H." + KEYS[k])]));
                if (k > 0) flight.add(ms(cells[column.get("UD." + KEYS[k - 1] + "." + KEYS[k])]));
            }
            subjects.computeIfAbsent(cells[0], ignored -> new ArrayList<>()).add(new Rep(paper, dwell + ";" + flight));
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
            eers.add(equalErrorRate(genuine, impostor));
        }
        System.out.printf(Locale.ROOT, "%n1. Replication (paper protocol, 31 features in ms): mean EER %.3f (sd %.3f); "
                        + "paper reports 0.096 (sd 0.069) for scaled Manhattan.%n",
                mean(eers), sd(eers));
    }

    private static void appConditions(Map<String, List<Rep>> subjects) {
        var features = new LinkedHashMap<String, List<double[]>>();
        int dropped = 0;
        for (var subject : subjects.entrySet()) {
            var list = new ArrayList<double[]>();
            for (Rep rep : subject.getValue()) {
                double[] f = TypingRhythm.features(rep.browserSample(), KEYS.length);
                if (f == null) dropped++;
                list.add(f);
            }
            features.put(subject.getKey(), list);
        }
        System.out.printf(Locale.ROOT, "%n2. App conditions (16 resampled features, sliding window of the newest %d, "
                + "cutoff %.3f). Reps rejected by the parser (a gap over 3 s): %d of %d.%n",
                TypingRhythmPolicy.HISTORY, TypingRhythmPolicy.CUTOFF, dropped, subjects.size() * REPS);

        // Owner: each rep against the newest HISTORY earlier usable reps (needs MIN_HISTORY), as in the app.
        // Attackers: the other subjects' first 5 reps (just learned the password) and reps 201-205 (practiced),
        // against the owner's window at reps 20, 100, 200 and 400.
        var allGenuine = new ArrayList<Double>();
        var allNew = new ArrayList<Double>();
        var allPracticed = new ArrayList<Double>();
        var eers = new ArrayList<Double>();
        var firstSessionGenuine = new ArrayList<Double>();
        var sessionStarts = new ArrayList<Double>();
        for (var subject : features.entrySet()) {
            var reps = subject.getValue();
            var genuine = new ArrayList<Double>();
            for (int k = 0; k < reps.size(); k++) {
                if (reps.get(k) == null) continue;
                var window = window(reps, k);
                if (window.size() < TypingRhythmPolicy.MIN_HISTORY) continue;
                double distance = TypingRhythm.distance(reps.get(k), window);
                genuine.add(distance);
                if (k < 50) firstSessionGenuine.add(distance);
                if (k >= 50 && k % 50 == 0) sessionStarts.add(distance);
            }
            var newcomers = new ArrayList<Double>();
            var practiced = new ArrayList<Double>();
            for (int end : new int[] {20, 100, 200, 400}) {
                var window = window(reps, end);
                for (var other : features.entrySet()) {
                    if (other.getKey().equals(subject.getKey())) continue;
                    for (int r = 0; r < 5; r++) {
                        if (other.getValue().get(r) != null) {
                            newcomers.add(TypingRhythm.distance(other.getValue().get(r), window));
                        }
                        if (other.getValue().get(200 + r) != null) {
                            practiced.add(TypingRhythm.distance(other.getValue().get(200 + r), window));
                        }
                    }
                }
            }
            allGenuine.addAll(genuine);
            allNew.addAll(newcomers);
            allPracticed.addAll(practiced);
            eers.add(equalErrorRate(sorted(genuine), sorted(newcomers)));
        }
        double cutoff = TypingRhythmPolicy.CUTOFF;
        double[] genuine = sorted(allGenuine);
        System.out.printf(Locale.ROOT, "   owner's logins flagged:                 %5.1f%% (first session only: %.1f%%)%n",
                100 * above(genuine, cutoff), 100 * above(sorted(firstSessionGenuine), cutoff));
        System.out.printf(Locale.ROOT, "   attacker who just learned it, flagged:  %5.1f%%%n", 100 * above(sorted(allNew), cutoff));
        System.out.printf(Locale.ROOT, "   practiced attacker (reps 201-205):      %5.1f%%%n",
                100 * above(sorted(allPracticed), cutoff));
        System.out.printf(Locale.ROOT, "   mean per-subject EER vs new attackers:  %.3f (sd %.3f)%n", mean(eers), sd(eers));
        double fivePercent = genuine[(int) Math.ceil(.95 * genuine.length) - 1];
        System.out.printf(Locale.ROOT, "   cutoff for 5%% owner flags on this data: %.3f -> new attackers flagged %.1f%%, "
                        + "practiced %.1f%%%n",
                fivePercent, 100 * above(sorted(allNew), fivePercent), 100 * above(sorted(allPracticed), fivePercent));
        System.out.printf(Locale.ROOT, "   owner's first login of sessions 2-8 (window from the previous session, "
                + "closest to a login on another day): flagged %.1f%%%n", 100 * above(sorted(sessionStarts), cutoff));
        splitHalf(features);
        System.out.println("   trade-off (cutoff: owner flagged / new attacker flagged / practiced flagged):");
        for (double c : new double[] {1.0, 1.25, 1.5, cutoff, 2.0, 2.5, 3.0, 4.0}) {
            System.out.printf(Locale.ROOT, "     %.3f: %5.1f%% / %5.1f%% / %5.1f%%%n", c, 100 * above(genuine, c),
                    100 * above(sorted(allNew), c), 100 * above(sorted(allPracticed), c));
        }
        crossSession(features);
    }

    /**
     * Calibrates a cutoff for 5% owner flags on half the subjects (odd positions in the file) and measures it on
     * the other half, so the reported rates are not tuned on the people they are measured on.
     */
    private static void splitHalf(Map<String, List<double[]>> features) {
        var names = new ArrayList<>(features.keySet());
        var calibration = new ArrayList<Double>();
        var heldGenuine = new ArrayList<Double>();
        var heldStarts = new ArrayList<Double>();
        var heldNew = new ArrayList<Double>();
        var heldPracticed = new ArrayList<Double>();
        for (int s = 0; s < names.size(); s++) {
            var reps = features.get(names.get(s));
            boolean calibrate = s % 2 == 0;
            for (int k = 0; k < reps.size(); k++) {
                if (reps.get(k) == null) continue;
                var window = window(reps, k);
                if (window.size() < TypingRhythmPolicy.MIN_HISTORY) continue;
                double distance = TypingRhythm.distance(reps.get(k), window);
                if (calibrate) calibration.add(distance);
                else {
                    heldGenuine.add(distance);
                    if (k >= 50 && k % 50 == 0) heldStarts.add(distance);
                }
            }
            if (calibrate) continue;
            for (int end : new int[] {20, 100, 200, 400}) {
                var window = window(reps, end);
                for (int o = 1; o < names.size(); o += 2) {
                    // Attackers come from the calibration half, so none of them helped choose the cutoff on itself.
                    var other = features.get(names.get(o - 1));
                    for (int r = 0; r < 5; r++) {
                        if (other.get(r) != null) heldNew.add(TypingRhythm.distance(other.get(r), window));
                        if (other.get(200 + r) != null) heldPracticed.add(TypingRhythm.distance(other.get(200 + r), window));
                    }
                }
            }
        }
        double[] calibrated = sorted(calibration);
        double cutoff = calibrated[(int) Math.ceil(.95 * calibrated.length) - 1];
        System.out.printf(Locale.ROOT, "   split-half: cutoff for 5%% owner flags on %d subjects = %.17g; on the other %d: "
                        + "owner %.1f%% (session starts %.1f%%), new attacker %.1f%%, practiced %.1f%%%n",
                (names.size() + 1) / 2, cutoff, names.size() / 2, 100 * above(sorted(heldGenuine), cutoff),
                100 * above(sorted(heldStarts), cutoff), 100 * above(sorted(heldNew), cutoff),
                100 * above(sorted(heldPracticed), cutoff));
    }

    /**
     * Closest to real logins, which happen on different days: the history is the first 3 reps of every earlier
     * session (so it spans days), and the owner's test is the first rep of sessions 5-8 (at least 12 history reps).
     * Attackers (other subjects' first 5 and reps 201-205) are compared with the same histories.
     */
    private static void crossSession(Map<String, List<double[]>> features) {
        var owner = new ArrayList<Double>();
        var newcomers = new ArrayList<Double>();
        var practiced = new ArrayList<Double>();
        for (var subject : features.entrySet()) {
            var reps = subject.getValue();
            for (int session = 4; session < 8; session++) {
                var history = new ArrayList<double[]>();
                for (int earlier = 0; earlier < session; earlier++) {
                    for (int r = 0; r < 3; r++) {
                        if (reps.get(50 * earlier + r) != null) history.add(reps.get(50 * earlier + r));
                    }
                }
                if (reps.get(50 * session) != null) owner.add(TypingRhythm.distance(reps.get(50 * session), history));
                if (session != 7) continue;
                for (var other : features.entrySet()) {
                    if (other.getKey().equals(subject.getKey())) continue;
                    for (int r = 0; r < 5; r++) {
                        if (other.getValue().get(r) != null) {
                            newcomers.add(TypingRhythm.distance(other.getValue().get(r), history));
                        }
                        if (other.getValue().get(200 + r) != null) {
                            practiced.add(TypingRhythm.distance(other.getValue().get(200 + r), history));
                        }
                    }
                }
            }
        }
        double[] o = sorted(owner), n = sorted(newcomers), p = sorted(practiced);
        System.out.printf(Locale.ROOT, "%n3. Across days (history = first 3 reps of each earlier session, test = first rep "
                + "of sessions 5-8; %d owner logins):%n", o.length);
        System.out.printf(Locale.ROOT, "   EER vs new attackers %.3f, vs practiced %.3f%n",
                equalErrorRate(o, n), equalErrorRate(o, p));
        System.out.println("   cutoff: owner flagged / new attacker flagged / practiced flagged");
        for (double c : new double[] {1.5, TypingRhythmPolicy.CUTOFF, 2.0, 2.5, 3.0, 3.5, 4.0, 5.0}) {
            System.out.printf(Locale.ROOT, "     %.3f: %5.1f%% / %5.1f%% / %5.1f%%%n", c, 100 * above(o, c),
                    100 * above(n, c), 100 * above(p, c));
        }
        for (double target : new double[] {.05, .10}) {
            double cut = o[(int) Math.ceil((1 - target) * o.length) - 1];
            System.out.printf(Locale.ROOT, "   cutoff for %.0f%% owner flags: %.3f -> new %.1f%%, practiced %.1f%%%n",
                    100 * target, cut, 100 * above(n, cut), 100 * above(p, cut));
        }
    }

    /** The newest HISTORY usable reps before index end. */
    private static List<double[]> window(List<double[]> reps, int end) {
        var window = new ArrayList<double[]>();
        for (int k = end - 1; k >= 0 && window.size() < TypingRhythmPolicy.HISTORY; k--) {
            if (reps.get(k) != null) window.add(reps.get(k));
        }
        return window;
    }

    private static double[] sorted(List<Double> values) {
        return values.stream().mapToDouble(Double::doubleValue).sorted().toArray();
    }

    private static double above(double[] sorted, double cutoff) {
        return MlTypingRhythmEvaluation.above(sorted, cutoff);
    }

    private static double equalErrorRate(double[] genuine, double[] impostor) {
        return MlTypingRhythmEvaluation.equalErrorRate(new MlTypingRhythmEvaluation.Scores(genuine, impostor));
    }

    private static double mean(List<Double> values) {
        return values.stream().mapToDouble(Double::doubleValue).average().orElse(Double.NaN);
    }

    private static double sd(List<Double> values) {
        double m = mean(values);
        return Math.sqrt(values.stream().mapToDouble(v -> (v - m) * (v - m)).sum() / (values.size() - 1));
    }
}
