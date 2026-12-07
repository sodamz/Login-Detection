package com.example.login_detection.ml;

import com.example.login_detection.ml.AccountBehaviorModel.Example;
import com.example.login_detection.ml.MlTrainingEvaluation.Counts;
import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/** Paired synthetic ablation of login time conditioned on the current verified device. */
public final class MlDeviceHourComparison {
    private static final long TRAIN_DEVICE_SEED = 2026121001L;
    private static final long TRAIN_BEHAVIOR_SEED = 2026121002L;
    private static final long TRAIN_COMBINATION_SEED = 2026121901L;
    private static final long DEFAULT_EVALUATION_SEED = 2026121907L;
    private static final double MAX_VALIDATION_FPR = .035;
    private static final double NORMAL_SHIFT_SHARE = .12;
    private static final double MIMIC_SHIFT_SHARE = .50;

    private enum Combination {
        ORDINARY,
        LEGITIMATE_SHIFT,
        MIMIC_SHIFTED,
        MIMIC_ALIGNED
    }

    private record Observation(Example example, Combination combination, double conditionalFrequency) {
        boolean available() {
            return example.device().row().vector() != null && Double.isFinite(conditionalFrequency);
        }

        double[] featureVector(boolean includeJointFrequency) {
            double[] base = example.withBehaviorFeatures().vector();
            return includeJointFrequency ? vector(base, conditionalFrequency) : base;
        }
    }

    private record Pair(Observation observation, Scored baseline, Scored candidate) {
    }

    private MlDeviceHourComparison() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2 || args.length > 3) {
            throw new IllegalArgumentException("Usage: MlDeviceHourComparison <labeled-fit.csv> "
                    + "<fresh evaluation output parent> [evaluation seed]");
        }
        long seed = args.length == 3 ? Long.parseLong(args[2]) : DEFAULT_EVALUATION_SEED;
        var training = read(Path.of(args[0]), "train");
        Path evaluation = MlBenchmarkDatasetGenerator.generate(Path.of(args[1]), seed);
        var validation = read(evaluation.resolve("validation.csv"), "validation");
        var test = read(evaluation.resolve("test.csv"), "test");
        MlTrainingEvaluation.checkDisjoint(training, validation, test);

        var trainingContext = trainingObservations(training);
        var baseline = fit(trainingContext, false);
        var candidate = fit(trainingContext, true);
        var validationContext = overlay(validation, 2026121911L, 2026121912L, 2026121913L);
        var validationScores = score(validationContext, baseline, candidate);
        double baselineThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(Pair::baseline).toList(), MAX_VALIDATION_FPR);
        double candidateThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(Pair::candidate).toList(), MAX_VALIDATION_FPR);
        var testContext = overlay(test, 2026121921L, 2026121922L, 2026121923L);
        var testScores = score(testContext, baseline, candidate);

        System.out.println("SYNTHETIC ONLY: paired V5 vs V6 ablation. Both refit on the same rows, labels and model family.");
        System.out.println("V6 adds the estimated share of prior logins on the current verified device "
                + "that fall in the current four-hour time bucket.");
        System.out.println("Joint frequency is bounded by both marginal frequencies. Unregistered devices use zero "
                + "with a separate missing-device indicator.");
        System.out.println("Trusted devices with no prior observations are unavailable to both variants in this paired test. "
                + "The runtime can fall back to V5 outside this common cohort.");
        System.out.printf(Locale.ROOT, "A joint-frequency decrease is planted in %.0f%% of eligible normal cases "
                        + "and %.0f%% of eligible trusted context mimics, using the same decrease distribution.%n",
                100 * NORMAL_SHIFT_SHARE, 100 * MIMIC_SHIFT_SHARE);
        System.out.println("Eligible examples have known history and enough room for the joint frequency to decrease. "
                + "Aligned mimics keep the same joint sampling as ordinary logins.");
        System.out.printf(Locale.ROOT, "Fresh synthetic evaluation seed: %d. Shared labeled fit: %d/%d available rows.%n",
                seed, trainingContext.size(), training.size());
        System.out.printf(Locale.ROOT, "Equal validation FPR target: %.2f%%. V5 cutoff %.17g | V6 cutoff %.17g%n",
                100 * MAX_VALIDATION_FPR, baselineThreshold, candidateThreshold);
        report("Validation", validationScores, row -> true, baselineThreshold, candidateThreshold);
        report("Held-out test", testScores, row -> true, baselineThreshold, candidateThreshold);
        report("Context mimic — all", testScores, MlDeviceHourComparison::mimic,
                baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device", testScores, row -> mimic(row)
                        && row.observation().example().device().trusted(),
                baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device, planted joint decrease", testScores,
                row -> row.observation().combination() == Combination.MIMIC_SHIFTED,
                baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device, aligned joint frequency", testScores,
                row -> row.observation().combination() == Combination.MIMIC_ALIGNED,
                baselineThreshold, candidateThreshold);
        report("Normal — legitimate joint decrease", testScores,
                row -> row.observation().combination() == Combination.LEGITIMATE_SHIFT,
                baselineThreshold, candidateThreshold);
        report("Normal — other known-history logins", testScores,
                row -> row.baseline().row().label() == 0 && row.baseline().score() != null
                        && row.observation().combination() != Combination.LEGITIMATE_SHIFT,
                baselineThreshold, candidateThreshold);
        System.out.println("\nUnscored cases are reported outside rate denominators. This is not a live efficacy estimate.");
    }

    private static List<Observation> trainingObservations(List<Row> rows) {
        return overlay(rows, TRAIN_DEVICE_SEED, TRAIN_BEHAVIOR_SEED, TRAIN_COMBINATION_SEED).stream()
                .filter(Observation::available).toList();
    }

    private static LabeledLoginRiskModel fit(List<Observation> training, boolean includeJointFrequency) {
        return LabeledLoginRiskModel.fit(
                training.stream().map(observation -> observation.featureVector(includeJointFrequency)).toArray(double[][]::new),
                training.stream().mapToInt(row -> row.example().device().row().label()).toArray());
    }

    private static double[] vector(double[] existing7D, double currentDeviceHourFrequency) {
        if (existing7D == null || existing7D.length != 7) {
            throw new IllegalArgumentException("Expected seven complete V5 features");
        }
        if (!Double.isFinite(currentDeviceHourFrequency)
                || currentDeviceHourFrequency < 0 || currentDeviceHourFrequency > 1) {
            throw new IllegalArgumentException("Expected a finite current-device hour frequency from 0 to 1");
        }
        double[] expanded = Arrays.copyOf(existing7D, 8);
        expanded[7] = currentDeviceHourFrequency;
        return expanded;
    }

    private static List<Observation> overlay(List<Row> rows, long deviceSeed, long behaviorSeed, long combinationSeed) {
        var examples = AccountBehaviorModel.overlay(TrustedDeviceFeatureModel.overlay(rows, deviceSeed), behaviorSeed);
        var assignmentRandom = new Random(combinationSeed);
        Set<String> shiftedMimicIds = selectShift(examples,
                row -> canShift(row) && isMimic(row), MIMIC_SHIFT_SHARE, assignmentRandom);
        Set<String> shiftedNormalIds = selectShift(examples,
                row -> canShift(row) && row.device().row().label() == 0, NORMAL_SHIFT_SHARE, assignmentRandom);
        var featureRandom = new Random(combinationSeed + 1);
        return examples.stream().map(example -> {
            String id = example.device().row().id();
            Combination combination = Combination.ORDINARY;
            if (shiftedMimicIds.contains(id)) {
                combination = Combination.MIMIC_SHIFTED;
            } else if (shiftedNormalIds.contains(id)) {
                combination = Combination.LEGITIMATE_SHIFT;
            } else if (example.device().trusted() && isMimic(example)) {
                combination = Combination.MIMIC_ALIGNED;
            }
            return new Observation(example, combination, conditionalFrequency(example, combination, featureRandom));
        }).toList();
    }

    private static Set<String> selectShift(
            List<Example> cases, Predicate<Example> eligible, double share, Random random
    ) {
        var pool = new ArrayList<>(cases.stream().filter(eligible).toList());
        Collections.shuffle(pool, random);
        return pool.subList(0, (int) Math.round(pool.size() * share)).stream()
                .map(example -> example.device().row().id()).collect(Collectors.toSet());
    }

    private static boolean canShift(Example example) {
        double hour = example.hourFrequency();
        double device = example.deviceFrequency();
        return example.device().trusted() && hour * device - lowerJoint(hour, device) > 1e-12;
    }

    private static double conditionalFrequency(Example example, Combination combination, Random random) {
        double device = example.deviceFrequency();
        if (example.device().row().vector() == null) {
            return Double.NaN;
        }
        if (!example.device().trusted()) {
            return 0;
        }
        if (device == 0) {
            return Double.NaN;
        }
        double hour = example.hourFrequency();
        double lower = lowerJoint(hour, device);
        double upper = Math.min(hour, device);
        double expected = hour * device;
        boolean shifted = combination == Combination.MIMIC_SHIFTED || combination == Combination.LEGITIMATE_SHIFT;
        double joint;
        if (shifted) {
            joint = expected - (.60 + .40 * random.nextDouble()) * (expected - lower);
        } else {
            double jitter = .30 * (2 * random.nextDouble() - 1);
            joint = expected + jitter * (jitter > 0 ? upper - expected : expected - lower);
        }
        return Math.min(upper, Math.max(lower, joint)) / device;
    }

    private static double lowerJoint(double hour, double device) {
        return Math.max(0, hour + device - 1);
    }

    private static boolean mimic(Pair row) {
        return isMimic(row.observation().example());
    }

    private static boolean isMimic(Example example) {
        return example.device().row().scenario().equals("CONTEXT_MIMIC");
    }

    private static List<Row> read(Path file, String split) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(file), split, "synthetic-v2");
    }

    private static List<Pair> score(List<Observation> rows, LabeledLoginRiskModel baseline, LabeledLoginRiskModel candidate) {
        return rows.stream().map(observation -> {
            Row row = observation.example().withBehaviorFeatures();
            if (!observation.available()) {
                var unscored = new Scored(row, null);
                return new Pair(observation, unscored, unscored);
            }
            return new Pair(observation, new Scored(row, baseline.score(row.vector())),
                    new Scored(row, candidate.score(vector(row.vector(), observation.conditionalFrequency()))));
        }).toList();
    }

    private static void report(
            String label, List<Pair> scores, Predicate<Pair> filter, double baselineThreshold, double candidateThreshold
    ) {
        var group = scores.stream().filter(filter).toList();
        System.out.printf(Locale.ROOT, "%n%s (n=%d)%n", label, group.size());
        print("V5", MlTrainingEvaluation.counts(group.stream().map(Pair::baseline).toList(), baselineThreshold));
        print("V6", MlTrainingEvaluation.counts(group.stream().map(Pair::candidate).toList(), candidateThreshold));
    }

    private static void print(String model, Counts counts) {
        System.out.printf(Locale.ROOT, "  %s TP=%d FP=%d TN=%d FN=%d FPR=%s Recall=%s Unscored=%d/%d%n",
                model, counts.tp(), counts.fp(), counts.tn(), counts.fn(), percent(counts.fpr()),
                percent(counts.recall()), counts.unknownNormal(), counts.unknownAttack());
    }

    private static String percent(double value) {
        return Double.isNaN(value) ? "n/a" : String.format(Locale.ROOT, "%.2f%%", 100 * value);
    }
}
