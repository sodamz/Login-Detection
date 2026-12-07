package com.example.login_detection.ml;

import com.example.login_detection.ml.AccountBehaviorModel.Example;
import com.example.login_detection.ml.MlTrainingEvaluation.Counts;
import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;
import com.example.login_detection.ml.TrustedDeviceFeatureModel.Cohort;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.SplittableRandom;
import java.util.function.Predicate;

/** Paired synthetic ablation of failures involving other accounts at the same IP. */
public final class MlCrossAccountFailureComparison {
    private static final int V5_WIDTH = 7;
    private static final double VALIDATION_FPR_LIMIT = .035;
    private static final long TRAIN_DEVICE_SEED = 2026121001L;
    private static final long TRAIN_BEHAVIOR_SEED = 2026121002L;
    private static final long TRAIN_ACTIVITY_SEED = 2026122001L;
    private static final long DEFAULT_EVALUATION_SEED = 2026122009L;
    private static final long EVALUATION_OVERLAY_SALT = 0x16E53C261BE49977L;
    private static final double SHARED_IP_SHARE = .35;
    private static final double AMBIENT_BURST_SHARE = .16;
    private static final double AMBIENT_SINGLE_SHARE = .25;
    private static final double MIMIC_ACTIVITY_SHARE = .35;
    private static final double REPEATED_ACTIVITY_SHARE = .40;
    private static final double AMBIGUOUS_ACTIVITY_SHARE = .24;

    private record Observation(
            Example example, boolean sharedIp, boolean concurrentActivity, long otherAccounts
    ) {
        Row base() {
            return example.withBehaviorFeatures();
        }

        String scenario() {
            return example.device().row().scenario();
        }
    }

    private record Pair(Observation observation, Scored baseline, Scored candidate) {
    }

    private MlCrossAccountFailureComparison() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2 || args.length > 3) {
            throw new IllegalArgumentException("Usage: MlCrossAccountFailureComparison <labeled-fit.csv> "
                    + "<fresh evaluation output parent> [evaluation seed]");
        }
        long seed = args.length == 3 ? Long.parseLong(args[2]) : DEFAULT_EVALUATION_SEED;
        var training = read(Path.of(args[0]), "train");
        Path evaluation = MlBenchmarkDatasetGenerator.generate(Path.of(args[1]), seed);
        var validation = read(evaluation.resolve("validation.csv"), "validation");
        var test = read(evaluation.resolve("test.csv"), "test");
        MlTrainingEvaluation.checkDisjoint(training, validation, test);

        var baseline = MlLabeledLoginComparison.fit(training);
        var candidate = fit(training);
        var evaluationSeeds = new SplittableRandom(seed ^ EVALUATION_OVERLAY_SALT);
        var validationScores = score(validation, evaluationSeeds.split(), baseline, candidate);
        double baselineThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(Pair::baseline).toList(), VALIDATION_FPR_LIMIT);
        double candidateThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(Pair::candidate).toList(), VALIDATION_FPR_LIMIT);
        // Score the identical test cases only after both validation cutoffs are fixed.
        var testScores = score(test, evaluationSeeds.split(), baseline, candidate);

        System.out.println("SYNTHETIC ONLY: paired V5 vs cross-account activity ablation.");
        System.out.println("Both models fit the same complete labeled rows and logistic model family. "
                + "The candidate adds only count / (count + 3), where count is the hypothetical number "
                + "of distinct other registered accounts with failed logins at the same IP in the previous 10 minutes.");
        System.out.printf(Locale.ROOT, "Assumptions: %.0f%% of cases use shared-IP conditions. "
                        + "Ordinary shared-IP traffic includes a %.0f%% ambient burst chance; other shared-IP cases "
                        + "have a %.0f%% chance of one unrelated account failure.%n",
                SHARED_IP_SHARE * 100, AMBIENT_BURST_SHARE * 100, AMBIENT_SINGLE_SHARE * 100);
        System.out.printf(Locale.ROOT, "Planted contemporaneous activity applies with probabilities %.0f%% for context mimics, "
                        + "%.0f%% for repeated failures and %.0f%% for ambiguous failures. "
                        + "Planted and benign bursts use the same overlapping 1–6 count distribution.%n",
                MIMIC_ACTIVITY_SHARE * 100, REPEATED_ACTIVITY_SHARE * 100, AMBIGUOUS_ACTIVITY_SHARE * 100);
        System.out.println("Context mimics without planted activity share the same ambient count distribution as ordinary logins. "
                + "No scenario names or labels are scoring features.");
        System.out.printf(Locale.ROOT, "Fresh base and overlay seed: %d. Shared labeled fit: %d/%d available rows.%n",
                seed, training.stream().filter(row -> row.vector() != null).count(), training.size());
        System.out.printf(Locale.ROOT, "Equal validation FPR limit %.2f%%. V5 cutoff %.17g | candidate cutoff %.17g%n",
                100 * VALIDATION_FPR_LIMIT, baselineThreshold, candidateThreshold);

        report("Validation", validationScores, row -> true, baselineThreshold, candidateThreshold);
        report("Held-out test", testScores, row -> true, baselineThreshold, candidateThreshold);
        report("Normal shared IP", testScores, row -> normal(row) && row.observation().sharedIp(),
                baselineThreshold, candidateThreshold);
        report("Normal shared IP — elevated ambient failures", testScores,
                row -> normal(row) && row.observation().sharedIp() && row.observation().otherAccounts() >= 2,
                baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device", testScores,
                MlCrossAccountFailureComparison::trustedMimic, baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device, planted concurrent activity", testScores,
                row -> trustedMimic(row) && row.observation().concurrentActivity(),
                baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device, ordinary ambient activity", testScores,
                row -> trustedMimic(row) && !row.observation().concurrentActivity(),
                baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device, zero other-account failures", testScores,
                row -> trustedMimic(row) && row.observation().otherAccounts() == 0,
                baselineThreshold, candidateThreshold);
        for (Cohort cohort : Cohort.values()) {
            report(cohort.name(), testScores, row -> cohort.name().equals(row.observation().scenario()),
                    baselineThreshold, candidateThreshold);
        }
        System.out.println("\nThe synthetic assumptions affect these results. Unscored cases are outside rate denominators.");
    }

    static LabeledLoginRiskModel fit(List<Row> rows) {
        var training = overlay(rows, TRAIN_DEVICE_SEED, TRAIN_BEHAVIOR_SEED, TRAIN_ACTIVITY_SEED).stream()
                .filter(row -> row.example().device().row().vector() != null)
                .toList();
        return LabeledLoginRiskModel.fit(training.stream()
                        .map(row -> vector(row.base().vector(), row.otherAccounts())).toArray(double[][]::new),
                training.stream().mapToInt(row -> row.example().device().row().label()).toArray());
    }

    static double[] vector(double[] existing7D, long otherAccounts) {
        if (existing7D == null || existing7D.length != V5_WIDTH) {
            throw new IllegalArgumentException("Expected seven complete V5 features");
        }
        if (otherAccounts < 0) {
            throw new IllegalArgumentException("Other-account count cannot be negative");
        }
        double[] expanded = Arrays.copyOf(existing7D, V5_WIDTH + 1);
        expanded[V5_WIDTH] = otherAccounts / (otherAccounts + 3.0);
        return expanded;
    }

    private static List<Observation> overlay(List<Row> rows, long deviceSeed, long behaviorSeed, long activitySeed) {
        var examples = AccountBehaviorModel.overlay(TrustedDeviceFeatureModel.overlay(rows, deviceSeed), behaviorSeed);
        var random = new SplittableRandom(activitySeed);
        return examples.stream().map(example -> simulate(example, random)).toList();
    }

    private static Observation simulate(Example example, SplittableRandom random) {
        var cohort = Cohort.valueOf(example.device().row().scenario());
        double concurrentShare = switch (cohort) {
            case CONTEXT_MIMIC -> MIMIC_ACTIVITY_SHARE;
            case REPEATED_FAILURES -> REPEATED_ACTIVITY_SHARE;
            case AMBIGUOUS_FAILURES -> AMBIGUOUS_ACTIVITY_SHARE;
            default -> 0;
        };
        boolean shared = random.nextDouble() < SHARED_IP_SHARE;
        boolean concurrent = random.nextDouble() < concurrentShare;
        long otherAccounts = concurrent ? burst(random) : ambientCount(shared, random);
        return new Observation(example, shared, concurrent, otherAccounts);
    }

    private static int ambientCount(boolean shared, SplittableRandom random) {
        if (!shared) {
            return 0;
        }
        if (random.nextDouble() < AMBIENT_BURST_SHARE) {
            return burst(random);
        }
        return random.nextDouble() < AMBIENT_SINGLE_SHARE ? 1 : 0;
    }

    private static int burst(SplittableRandom random) {
        return 1 + random.nextInt(3) + random.nextInt(4);
    }

    private static List<Row> read(Path file, String split) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(file), split, "synthetic-v2");
    }

    private static List<Pair> score(
            List<Row> rows, SplittableRandom seeds, LabeledLoginRiskModel baseline, LabeledLoginRiskModel candidate
    ) {
        return overlay(rows, seeds.nextLong(), seeds.nextLong(), seeds.nextLong()).stream().map(observation -> {
            Row base = observation.base();
            if (base.vector() == null) {
                var unscored = new Scored(base, null);
                return new Pair(observation, unscored, unscored);
            }
            return new Pair(observation, new Scored(base, baseline.score(base.vector())),
                    new Scored(base, candidate.score(vector(base.vector(), observation.otherAccounts()))));
        }).toList();
    }

    private static boolean normal(Pair row) {
        return row.baseline().row().label() == 0;
    }

    private static boolean trustedMimic(Pair row) {
        return Cohort.CONTEXT_MIMIC.name().equals(row.observation().scenario())
                && row.observation().example().device().trusted();
    }

    private static void report(
            String title, List<Pair> rows, Predicate<Pair> predicate, double baselineThreshold, double candidateThreshold
    ) {
        var group = rows.stream().filter(predicate).toList();
        System.out.printf(Locale.ROOT, "%n%s (n=%d)%n", title, group.size());
        print("V5", MlTrainingEvaluation.counts(group.stream().map(Pair::baseline).toList(), baselineThreshold));
        print("Candidate", MlTrainingEvaluation.counts(group.stream().map(Pair::candidate).toList(), candidateThreshold));
    }

    private static void print(String model, Counts counts) {
        System.out.printf(Locale.ROOT, "  %-9s TP=%d FP=%d TN=%d FN=%d FPR=%s Recall=%s Unscored=%d/%d%n",
                model, counts.tp(), counts.fp(), counts.tn(), counts.fn(), percent(counts.fpr()),
                percent(counts.recall()), counts.unknownNormal(), counts.unknownAttack());
    }

    private static String percent(double fraction) {
        return Double.isNaN(fraction) ? "n/a" : String.format(Locale.ROOT, "%.2f%%", 100 * fraction);
    }
}
