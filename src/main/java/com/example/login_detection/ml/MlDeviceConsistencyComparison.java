package com.example.login_detection.ml;

import com.example.login_detection.ml.MlOtpFailureComparison.OtpCase;
import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;
import com.example.login_detection.ml.MlTrustedDeviceAgeComparison.Example;
import com.example.login_detection.ml.TrustedDeviceFeatureModel.Cohort;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.SplittableRandom;
import java.util.function.Predicate;

/**
 * Synthetic comparison of V9 against V10, which adds one device-consistency feature: how many of the
 * fingerprint attributes recorded when the trusted device was enrolled (browser family, OS, screen size,
 * time zone, language) differ at login, transformed as count / (count + 2).
 * Legitimate devices drift (travel, external monitors, OS reinstalls); attackers replaying a trusted-device
 * credential from another machine may or may not spoof them. Both use overlapping 1–3 mismatch counts.
 */
public final class MlDeviceConsistencyComparison {
    static final int V9_WIDTH = 11;
    static final int ATTRIBUTES = 5;
    private static final double FPR_LIMIT = .035;
    private static final long TRAINING_SEED = 2026120901L;
    private static final long EVALUATION_BASE_SEED = 7_400_000_001L;
    private static final long EVALUATION_SALT = 0x2F6B1D93A0C4E857L;

    enum Profile {
        TRAIN(MlTrustedDeviceAgeComparison.Profile.TRAIN, .12, .40, .20, .20),
        STRONG(MlTrustedDeviceAgeComparison.Profile.STRONG, .10, .55, .25, .10),
        WEAK(MlTrustedDeviceAgeComparison.Profile.WEAK, .18, .20, .10, .30);

        final MlTrustedDeviceAgeComparison.Profile age;
        final double ambientDrift;
        final double mimicMismatch;
        final double failureMismatch;
        /** Share of attackers who also control the account's mailbox and so pass an email step-up. */
        final double attackerEmailAccess;

        Profile(MlTrustedDeviceAgeComparison.Profile age, double ambientDrift, double mimicMismatch,
                double failureMismatch, double attackerEmailAccess) {
            this.attackerEmailAccess = attackerEmailAccess;
            this.age = age;
            this.ambientDrift = ambientDrift;
            this.mimicMismatch = mimicMismatch;
            this.failureMismatch = failureMismatch;
        }
    }

    /** One login. Untrusted or history-less logins have no age example and no fingerprint comparison. */
    private record Case(OtpCase otp, Row row, Example age, int mismatches, boolean planted, boolean emailAccess) {
        boolean trustedComplete() {
            return age != null;
        }

        boolean trustedMimic() {
            return trustedComplete() && Cohort.CONTEXT_MIMIC.name().equals(row.scenario());
        }

        boolean singleTypo() {
            return row.label() == 0 && row.vector() != null && row.vector()[0] == 1;
        }
    }

    private enum Routing { V8_ONLY, V9, V10 }

    /** What happens to a login. A step-up asks for an emailed code instead of blocking. */
    private enum Outcome { ALLOWED, STEP_UP_PASSED, STEP_UP_FAILED, BLOCKED }

    /**
     * Operating policies. The first three block when the routed score reaches its validation cutoff.
     * V9_STEP_UP keeps the V9 score and cutoff, and additionally asks a trusted-device login for an emailed
     * code whenever any enrollment fingerprint attribute differs. Legitimate users pass it; an attacker
     * passes only with mailbox access.
     */
    private enum Policy {
        V8_ONLY(Routing.V8_ONLY, false), V9(Routing.V9, false), V10(Routing.V10, false),
        V9_STEP_UP(Routing.V9, true);

        final Routing routing;
        final boolean stepUpOnMismatch;

        Policy(Routing routing, boolean stepUpOnMismatch) {
            this.routing = routing;
            this.stepUpOnMismatch = stepUpOnMismatch;
        }

        Outcome outcome(Case c, Double score, double cutoff) {
            if (score != null && score >= cutoff) return Outcome.BLOCKED;
            if (stepUpOnMismatch && c.trustedComplete() && c.mismatches() > 0) {
                boolean passes = c.row().label() == 0 || c.emailAccess();
                return passes ? Outcome.STEP_UP_PASSED : Outcome.STEP_UP_FAILED;
            }
            return Outcome.ALLOWED;
        }
    }

    private record Models(LabeledLoginRiskModel v8, LabeledLoginRiskModel v9, LabeledLoginRiskModel v10) {
        Double score(Case c, Routing routing) {
            if (c.row().vector() == null) return null;
            if (!c.trustedComplete() || routing == Routing.V8_ONLY) return v8.score(c.otp().v8Vector(c.row()));
            double[] v9Vector = v9Vector(c.age());
            return routing == Routing.V9 ? v9.score(v9Vector) : v10.score(vector(v9Vector, c.mismatches()));
        }
    }

    private MlDeviceConsistencyComparison() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2 || args.length > 3) {
            throw new IllegalArgumentException("Usage: MlDeviceConsistencyComparison <labeled-fit.csv> "
                    + "<fresh evaluation parent> [seed count, default 5]");
        }
        int seedCount = args.length == 3 ? Integer.parseInt(args[2]) : 5;
        var baseTrain = MlTrainingEvaluation.parse(Files.readAllBytes(Path.of(args[0])), "train", "synthetic-v2");
        var models = new Models(MlOtpFailureComparison.fit(baseTrain),
                MlTrustedDeviceAgeComparison.fit(baseTrain), fit(baseTrain));

        System.out.println("SYNTHETIC ONLY: deployed V8/V9 routing vs V10 (V9 + device fingerprint consistency).");
        System.out.println("V9 and V10 fit the same trusted labeled cases; V10 adds only mismatch / (mismatch + 2) "
                + "over " + ATTRIBUTES + " enrollment-time fingerprint attributes.");
        System.out.println("Untrusted and age-less logins use V8 in every routing; history-less logins stay unscored.");
        System.out.println("V9_STEP_UP: V9 blocking cutoff plus an emailed-code step-up for any trusted-device "
                + "fingerprint mismatch. Attackers pass the step-up only with mailbox access.");
        System.out.printf(Locale.ROOT, "Each routing uses one cutoff chosen on its validation split at FPR <= %.1f%%.%n",
                100 * FPR_LIMIT);
        printProfile(Profile.TRAIN);

        for (Profile profile : List.of(Profile.WEAK, Profile.STRONG)) {
            printProfile(profile);
            var tests = new ArrayList<Case>();
            var scored = new ArrayList<List<Scored>>();
            var cutoffs = new ArrayList<double[]>();
            for (int index = 0; index < seedCount; index++) {
                long seed = EVALUATION_BASE_SEED + 1000L * index + profile.ordinal();
                Path evaluation = MlBenchmarkDatasetGenerator.generate(Path.of(args[1]), seed);
                var validation = read(evaluation.resolve("validation.csv"), "validation");
                var test = read(evaluation.resolve("test.csv"), "test");
                MlTrainingEvaluation.checkDisjoint(baseTrain, validation, test);
                var seeds = new SplittableRandom(seed ^ EVALUATION_SALT);
                var validationCases = evaluationCases(validation, profile, seeds.split());
                // Cutoffs are fixed on validation before the held-out cases are generated or scored.
                double[] cut = Arrays.stream(Routing.values())
                        .mapToDouble(r -> MlTrainingEvaluation.selectThreshold(score(validationCases, models, r), FPR_LIMIT))
                        .toArray();
                var testCases = evaluationCases(test, profile, seeds.split());
                tests.addAll(testCases);
                for (Case c : testCases) {
                    scored.add(Arrays.stream(Routing.values()).map(r -> new Scored(c.row(), models.score(c, r))).toList());
                    cutoffs.add(cut);
                }
            }
            System.out.printf(Locale.ROOT, "%n== %s profile: %d fresh seeds, %d held-out logins ==%n",
                    profile, seedCount, tests.size());
            report("Held-out test (all scoreable)", tests, scored, cutoffs, c -> true);
            report("Trusted context mimic", tests, scored, cutoffs, Case::trustedMimic);
            report("Trusted context mimic - fingerprint mismatch present", tests, scored, cutoffs,
                    c -> c.trustedMimic() && c.mismatches() > 0);
            report("Trusted context mimic - fingerprint fully spoofed", tests, scored, cutoffs,
                    c -> c.trustedMimic() && c.mismatches() == 0);
            report("Normal - single password typo", tests, scored, cutoffs, Case::singleTypo);
            report("Normal trusted - benign fingerprint drift", tests, scored, cutoffs,
                    c -> c.row().label() == 0 && c.trustedComplete() && c.mismatches() > 0);
            long unscored = tests.stream().filter(c -> c.row().vector() == null && c.row().label() == 1).count();
            System.out.printf(Locale.ROOT, "Unscored suspicious logins (no verified history): %d%n", unscored);
        }
        System.out.println("\nThese synthetic fingerprint assumptions and rates do not establish real-world efficacy.");
    }

    static LabeledLoginRiskModel fit(List<Row> rows) {
        var random = new SplittableRandom(TRAINING_SEED);
        var training = MlTrustedDeviceAgeComparison.trainingCases(rows);
        double[][] features = new double[training.size()][];
        int[] labels = new int[training.size()];
        for (int index = 0; index < training.size(); index++) {
            Example example = training.get(index);
            features[index] = vector(v9Vector(example), mismatches(example.row(), Profile.TRAIN, random)[0]);
            labels[index] = example.row().label();
        }
        return LabeledLoginRiskModel.fit(features, labels);
    }

    static double[] vector(double[] v9, int mismatchedAttributes) {
        if (v9 == null || v9.length != V9_WIDTH) {
            throw new IllegalArgumentException("Expected eleven complete V9 features");
        }
        if (mismatchedAttributes < 0 || mismatchedAttributes > ATTRIBUTES) {
            throw new IllegalArgumentException("Fingerprint mismatch count out of range");
        }
        double[] extended = Arrays.copyOf(v9, V9_WIDTH + 1);
        extended[V9_WIDTH] = mismatchedAttributes / (mismatchedAttributes + 2.0);
        return extended;
    }

    private static double[] v9Vector(Example example) {
        return MlTrustedDeviceAgeComparison.vector(example.otp().v8Vector(example.row()),
                example.enrollment(), example.lastMfa());
    }

    /** Returns {mismatch count, planted ? 1 : 0}. */
    private static int[] mismatches(Row row, Profile profile, SplittableRandom random) {
        double plantedShare = switch (Cohort.valueOf(row.scenario())) {
            case CONTEXT_MIMIC -> profile.mimicMismatch;
            case REPEATED_FAILURES, AMBIGUOUS_FAILURES -> profile.failureMismatch;
            default -> 0;
        };
        boolean planted = random.nextDouble() < plantedShare;
        if (planted) {
            return new int[] {1 + Math.min(random.nextInt(3), random.nextInt(3)), 1};
        }
        if (random.nextDouble() < profile.ambientDrift) {
            return new int[] {random.nextDouble() < .8 ? 1 : 2, 0};
        }
        return new int[] {0, 0};
    }

    private static List<Case> evaluationCases(List<Row> rows, Profile profile, SplittableRandom seeds) {
        var otp = MlOtpFailureComparison.evaluationCases(rows, profile.age.otp, seeds.split());
        var ageRandom = new SplittableRandom(seeds.nextLong());
        var deviceRandom = new SplittableRandom(seeds.nextLong());
        var emailRandom = new SplittableRandom(seeds.nextLong());
        var cases = new ArrayList<Case>(otp.size());
        for (OtpCase o : otp) {
            Row row = o.v7().base();
            if (!o.v7().example().device().trusted() || row.vector() == null) {
                cases.add(new Case(o, row, null, 0, false, false));
                continue;
            }
            Example age = MlTrustedDeviceAgeComparison.simulate(o, profile.age, ageRandom);
            int[] mismatch = mismatches(row, profile, deviceRandom);
            boolean emailAccess = emailRandom.nextDouble() < profile.attackerEmailAccess;
            cases.add(new Case(o, row, age, mismatch[0], mismatch[1] == 1, emailAccess));
        }
        return cases;
    }

    private static List<Scored> score(List<Case> cases, Models models, Routing routing) {
        return cases.stream().map(c -> new Scored(c.row(), models.score(c, routing))).toList();
    }

    private static List<Row> read(Path file, String split) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(file), split, "synthetic-v2");
    }

    private static void printProfile(Profile profile) {
        System.out.printf(Locale.ROOT, "%s: benign fingerprint drift %.0f%%; mismatch planted in %.0f%% of trusted "
                        + "context mimics and %.0f%% of trusted failure attacks; %.0f%% of attackers have mailbox access.%n",
                profile, 100 * profile.ambientDrift, 100 * profile.mimicMismatch, 100 * profile.failureMismatch,
                100 * profile.attackerEmailAccess);
    }

    private static void report(String name, List<Case> cases, List<List<Scored>> scored, List<double[]> cutoffs,
                               Predicate<Case> filter) {
        int n = (int) cases.stream().filter(filter).count();
        System.out.printf(Locale.ROOT, "%n%s (n=%d)%n", name, n);
        for (Policy policy : Policy.values()) {
            int stopped = 0, missed = 0, blocked = 0, challenged = 0, normal = 0;
            for (int index = 0; index < cases.size(); index++) {
                Case c = cases.get(index);
                if (!filter.test(c)) continue;
                Double score = scored.get(index).get(policy.routing.ordinal()).score();
                if (score == null) continue;
                Outcome outcome = policy.outcome(c, score, cutoffs.get(index)[policy.routing.ordinal()]);
                if (c.row().label() == 1) {
                    if (outcome == Outcome.BLOCKED || outcome == Outcome.STEP_UP_FAILED) stopped++; else missed++;
                } else {
                    normal++;
                    if (outcome == Outcome.BLOCKED) blocked++;
                    if (outcome == Outcome.STEP_UP_PASSED) challenged++;
                }
            }
            int attacks = stopped + missed;
            System.out.printf(Locale.ROOT, "  %-10s stopped=%d/%d (%s) missed=%d | normal blocked=%d/%d (%s) "
                            + "step-up=%d (%s)%n", policy, stopped, attacks, ratio(stopped, attacks), missed,
                    blocked, normal, ratio(blocked, normal), challenged, ratio(challenged, normal));
        }
    }

    private static String ratio(int numerator, int denominator) {
        return denominator == 0 ? "n/a" : percent((double) numerator / denominator);
    }

    private static String percent(double value) {
        return Double.isNaN(value) ? "n/a" : String.format(Locale.ROOT, "%.2f%%", 100 * value);
    }
}
