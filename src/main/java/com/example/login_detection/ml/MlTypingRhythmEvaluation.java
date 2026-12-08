package com.example.login_detection.ml;

import com.example.login_detection.service.TypingRhythm;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.SplittableRandom;
import java.util.StringJoiner;

/**
 * SYNTHETIC ONLY: password typing rhythm, simulated, to choose the TypingRhythmPolicy cutoff and estimate what it
 * catches. No real keystroke data is used.
 *
 * Assumptions. Each password has digraph difficulties shared by everyone who types it (dwell sd 15 ms, flight sd
 * 60 ms). Each person has a base speed (dwell 100 +/- 20 ms, flight 160 +/- 50 ms) and personal per-position
 * habits; each login has an overall speed factor and per-key noise. The habit and noise sizes are set so that a
 * practiced impostor typing the same password gives an equal error rate of about 12% with 20 enrolment samples,
 * a little worse than the 9.6% Killourhy and Maxion (2009) report for the scaled Manhattan detector on their
 * benchmark with 200 enrolment samples. Attackers who type a password they only just learned are slower and
 * less even: an unfamiliarity factor of 1.0 to 1.4 on their times.
 */
public final class MlTypingRhythmEvaluation {
    static final double FALSE_REJECT_TARGET = .05;
    // Must match TypingRhythmPolicy: the signal needs this many typed confirmed logins and uses the newest MAX.
    static final int MIN_HISTORY = 10, MAX_HISTORY = 20;
    static final int USERS = 400;
    static final int GENUINE_TESTS = 20;
    static final int IMPOSTOR_TESTS = 20;
    static final long CALIBRATION_SEED = 9_100_000_001L;
    static final long EVALUATION_SEED = 9_200_000_001L;

    // Tuned so the practiced-impostor equal error rate is about 12% with 20 samples (see class comment).
    static final double HABIT_DWELL_MS = 14, HABIT_FLIGHT_MS = 38, SPEED_SD = .12, KEY_NOISE_SD = .26;

    private MlTypingRhythmEvaluation() {
    }

    record Password(double[] dwellDifficulty, double[] flightDifficulty) {
        static Password random(SplittableRandom random) {
            int length = 8 + random.nextInt(7);
            double[] dwell = new double[length], flight = new double[length - 1];
            for (int i = 0; i < length; i++) dwell[i] = gaussian(random) * 15;
            for (int i = 0; i < length - 1; i++) flight[i] = gaussian(random) * 60;
            return new Password(dwell, flight);
        }

        int length() {
            return dwellDifficulty.length;
        }
    }

    record Typist(double dwell, double flight, double[] dwellHabit, double[] flightHabit) {
        static Typist random(SplittableRandom random, int length) {
            double[] dwellHabit = new double[length], flightHabit = new double[length - 1];
            for (int i = 0; i < length; i++) dwellHabit[i] = gaussian(random) * HABIT_DWELL_MS;
            for (int i = 0; i < length - 1; i++) flightHabit[i] = gaussian(random) * HABIT_FLIGHT_MS;
            return new Typist(Math.max(50, 100 + 20 * gaussian(random)), Math.max(30, 160 + 50 * gaussian(random)),
                    dwellHabit, flightHabit);
        }

        /** One login: the raw interval string the browser would send. */
        String type(Password password, SplittableRandom random, double unfamiliarity) {
            double speed = Math.exp(SPEED_SD * gaussian(random)) * unfamiliarity;
            var dwell = new StringJoiner(",");
            var flight = new StringJoiner(",");
            for (int i = 0; i < password.length(); i++) {
                double value = (this.dwell + password.dwellDifficulty()[i] + dwellHabit[i]) * speed
                        * Math.exp(KEY_NOISE_SD * gaussian(random));
                dwell.add(String.valueOf(Math.round(Math.max(20, value))));
            }
            for (int i = 0; i < password.length() - 1; i++) {
                double value = (this.flight + password.flightDifficulty()[i] + flightHabit[i]) * speed
                        * Math.exp(KEY_NOISE_SD * gaussian(random));
                flight.add(String.valueOf(Math.round(Math.max(-100, value))));
            }
            return dwell + ";" + flight;
        }
    }

    record Scores(double[] genuine, double[] impostor) {
    }

    /**
     * Distances for each simulated account. historySize 0 draws it uniformly from MIN_HISTORY..MAX_HISTORY per account.
     */
    static Scores simulate(long seed, int historySize, double minUnfamiliarity, double maxUnfamiliarity) {
        var random = new SplittableRandom(seed);
        var genuine = new ArrayList<Double>();
        var impostor = new ArrayList<Double>();
        for (int u = 0; u < USERS; u++) {
            var password = Password.random(random);
            var owner = Typist.random(random, password.length());
            int size = historySize > 0 ? historySize : MIN_HISTORY + random.nextInt(MAX_HISTORY - MIN_HISTORY + 1);
            List<double[]> history = new ArrayList<>();
            for (int i = 0; i < size; i++) history.add(features(owner.type(password, random, 1), password));
            for (int i = 0; i < GENUINE_TESTS; i++) {
                genuine.add(TypingRhythm.score(features(owner.type(password, random, 1), password), history));
            }
            for (int i = 0; i < IMPOSTOR_TESTS; i++) {
                var attacker = Typist.random(random, password.length());
                double unfamiliarity = minUnfamiliarity + (maxUnfamiliarity - minUnfamiliarity) * random.nextDouble();
                impostor.add(TypingRhythm.score(
                        features(attacker.type(password, random, unfamiliarity), password), history));
            }
        }
        return new Scores(genuine.stream().mapToDouble(Double::doubleValue).sorted().toArray(),
                impostor.stream().mapToDouble(Double::doubleValue).sorted().toArray());
    }

    private static double[] features(String raw, Password password) {
        return TypingRhythm.features(raw, password.length());
    }

    /**
     * The score above which FALSE_REJECT_TARGET of simulated owners' logins fall. Informational only since the
     * deployed cutoff is calibrated on real typists (MlCmuKeystrokeEvaluation).
     */
    public static double calibrate() {
        double[] genuine = simulate(CALIBRATION_SEED, 0, 1, 1).genuine();
        return genuine[(int) Math.ceil((1 - FALSE_REJECT_TARGET) * genuine.length) - 1];
    }

    /** Held-out rates at the cutoff, history 10-20: owner's typed logins flagged, unfamiliar attackers flagged. */
    public static double[] rates(double cutoff) {
        var scores = simulate(EVALUATION_SEED, 0, 1, 1.4);
        return new double[] {above(scores.genuine(), cutoff), above(scores.impostor(), cutoff)};
    }

    static double above(double[] sorted, double cutoff) {
        int index = Arrays.binarySearch(sorted, cutoff);
        int firstAbove = index >= 0 ? index + 1 : -index - 1;
        while (firstAbove < sorted.length && sorted[firstAbove] <= cutoff) firstAbove++;
        return (double) (sorted.length - firstAbove) / sorted.length;
    }

    static double equalErrorRate(Scores scores) {
        double best = 1;
        for (double cutoff : scores.genuine()) {
            double falseReject = above(scores.genuine(), cutoff);
            double falseAccept = 1 - above(scores.impostor(), cutoff);
            best = Math.min(best, Math.max(falseReject, falseAccept));
        }
        return best;
    }

    public static void main(String[] args) {
        double cutoff = com.example.login_detection.service.TypingRhythmPolicy.CUTOFF;
        System.out.println("SYNTHETIC ONLY: password typing rhythm (TypingRhythm.score), simulated typists.");
        System.out.printf(Locale.ROOT, "deployed cutoff %.3f (from real typists); a synthetic calibration for %.0f%% "
                + "owner flags would be %.3f%n", cutoff, 100 * FALSE_REJECT_TARGET, calibrate());
        System.out.printf(Locale.ROOT, "%-34s %8s %12s %14s%n", "held-out scenario", "EER", "owner flagged",
                "impostor flagged");
        for (int history : new int[] {5, 10, 20, 0}) {
            for (double[] range : new double[][] {{1, 1}, {1, 1.4}}) {
                var scores = simulate(EVALUATION_SEED + history, history, range[0], range[1]);
                System.out.printf(Locale.ROOT, "%-34s %7.1f%% %11.1f%% %13.1f%%%n",
                        "history " + (history == 0 ? "10-20" : history) + (range[1] > 1 ? ", unfamiliar attacker"
                                : ", practiced impostor"),
                        100 * equalErrorRate(scores), 100 * above(scores.genuine(), cutoff),
                        100 * above(scores.impostor(), cutoff));
            }
        }
        System.out.println("These synthetic rates do not establish real-world accuracy.");
    }

    private static double gaussian(SplittableRandom random) {
        double u = 1 - random.nextDouble(), v = random.nextDouble();
        return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
    }
}
