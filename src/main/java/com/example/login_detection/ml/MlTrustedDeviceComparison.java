package com.example.login_detection.ml;

import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;
import com.example.login_detection.ml.TrustedDeviceFeatureModel.Cohort;
import com.example.login_detection.ml.TrustedDeviceFeatureModel.DeviceCase;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/** Compares email step-up experiments using the same hypothetical device status for each case. */
public final class MlTrustedDeviceComparison {
    private static final double V2_THRESHOLD = 0.6597952744545221;

    private record EvaluationCase(DeviceCase device, Double v2Score, Double deviceModelScore) {
        boolean suspicious() {
            return device.row().label() == 1;
        }

        boolean scoreable() {
            return v2Score != null;
        }

        boolean fixedMlFlag() {
            return scoreable() && v2Score >= V2_THRESHOLD;
        }

        boolean missingDeviceFlag() {
            return !device.trusted();
        }

        boolean combinedFlag() {
            return fixedMlFlag() || missingDeviceFlag();
        }

        boolean deviceModelFlag(double threshold) {
            return deviceModelScore != null && deviceModelScore >= threshold;
        }
    }

    private MlTrustedDeviceComparison() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            throw new IllegalArgumentException("Usage: MlTrustedDeviceComparison <v2 dataset directory>");
        }
        Path data = Path.of(args[0]);
        var train = read(data, "train");
        var validation = read(data, "validation");
        var test = read(data, "test");
        MlTrainingEvaluation.checkDisjoint(train, validation, test);

        var v2Model = MlTrainingEvaluation.fitTrainingRows(train);
        var deviceModel = TrustedDeviceFeatureModel.fit(train);
        var validationCases = TrustedDeviceFeatureModel.overlay(validation, 2026120802L);
        var validationScores = MlTrainingEvaluation.score(deviceModel, validationCases.stream()
                .map(DeviceCase::withDeviceFeature).toList());
        double deviceModelThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores, MlTrainingEvaluation.MAX_VALIDATION_FPR);

        // The fixed V2 threshold and newly calibrated threshold both precede held-out scoring.
        var testCases = TrustedDeviceFeatureModel.overlay(test, 2026120803L);
        var evaluated = testCases.stream().map(device -> score(device, v2Model, deviceModel)).toList();

        System.out.println("Synthetic trusted-device comparison. All policies use the same hypothetical login cases.");
        System.out.println("Flags represent a proposed email step-up after password success. Runtime rules are outside this comparison.");
        System.out.println("Device status is assigned by deterministic, score-independent sampling within each synthetic cohort.");
        System.out.println("Missing receipt is more frequent in some suspicious cohorts by assumption; the results depend on this mix.");
        System.out.println("A context-mimic login with a trusted receipt still looks like an ordinary login to this signal.");
        System.out.printf(Locale.ROOT, "%nFixed 4D V2 cutoff: %.17g%n", V2_THRESHOLD);
        System.out.printf(Locale.ROOT, "5D cutoff selected on validation only: %.17g%n", deviceModelThreshold);
        var validationCounts = MlTrainingEvaluation.counts(validationScores, deviceModelThreshold);
        System.out.printf(Locale.ROOT, "5D validation FPR=%.2f%% Recall=%.2f%%%n",
                100 * validationCounts.fpr(), 100 * validationCounts.recall());
        printMix(testCases);

        var known = evaluated.stream().filter(EvaluationCase::scoreable).toList();
        var unknown = evaluated.stream().filter(row -> !row.scoreable()).toList();
        printPolicies("Held-out scoreable cases", known, deviceModelThreshold);
        printPolicies("Held-out cold starts (model scores unavailable)", unknown, deviceModelThreshold);
        printPolicies("All held-out cases", evaluated, deviceModelThreshold);

        for (Cohort cohort : Cohort.values()) {
            var group = known.stream().filter(row -> cohort.name().equals(row.device().row().scenario())).toList();
            if (!group.isEmpty()) {
                printPolicies("Held-out " + cohort, group, deviceModelThreshold);
            }
        }
        var mimic = known.stream().filter(row -> Cohort.CONTEXT_MIMIC.name().equals(row.device().row().scenario())).toList();
        printPolicies("Held-out CONTEXT_MIMIC with a trusted device",
                mimic.stream().filter(row -> row.device().trusted()).toList(), deviceModelThreshold);
        printPolicies("Held-out CONTEXT_MIMIC without a trusted device",
                mimic.stream().filter(EvaluationCase::missingDeviceFlag).toList(), deviceModelThreshold);
        System.out.println("\nUnscored cases produce no ML flags; this reports a policy outcome, not an ML prediction. "
                + "Synthetic rates are not estimates of live detection or user friction.");
    }

    private static List<Row> read(Path data, String split) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(data.resolve(split + ".csv")), split, "synthetic-v2");
    }

    private static EvaluationCase score(DeviceCase device, IsolationForestModel v2Model, IsolationForestModel deviceModel) {
        double[] base = device.row().vector();
        if (base == null) {
            return new EvaluationCase(device, null, null);
        }
        return new EvaluationCase(device, v2Model.score(base),
                deviceModel.score(TrustedDeviceFeatureModel.vector(base, device.trusted())));
    }

    private static void printMix(List<DeviceCase> testCases) {
        System.out.println("\nHeld-out trust mix (assumed)");
        for (Cohort cohort : Cohort.values()) {
            var group = testCases.stream().filter(row -> cohort.name().equals(row.row().scenario())).toList();
            long missing = group.stream().filter(row -> !row.trusted()).count();
            System.out.printf(Locale.ROOT, "  %-20s missing %3d/%-3d (%d%% target)%n",
                    cohort, missing, group.size(), cohort.missingPercent);
        }
    }

    private static void printPolicies(String title, List<EvaluationCase> cases, double deviceModelThreshold) {
        System.out.println("\n" + title);
        printPolicy("4D ML, fixed cutoff", cases, EvaluationCase::fixedMlFlag);
        printPolicy("Missing trusted device", cases, EvaluationCase::missingDeviceFlag);
        printPolicy("4D ML OR missing device", cases, EvaluationCase::combinedFlag);
        printPolicy("5D ML, validation cutoff", cases, row -> row.deviceModelFlag(deviceModelThreshold));
    }

    private static void printPolicy(String name, List<EvaluationCase> cases, Predicate<EvaluationCase> flag) {
        var normal = cases.stream().filter(row -> !row.suspicious()).toList();
        var suspicious = cases.stream().filter(EvaluationCase::suspicious).toList();
        long normalFlagged = normal.stream().filter(flag).count();
        long suspiciousFlagged = suspicious.stream().filter(flag).count();
        System.out.printf(Locale.ROOT, "  %-25s normal %s   suspicious %s%n",
                name, ratio(normalFlagged, normal.size()), ratio(suspiciousFlagged, suspicious.size()));
    }

    private static String ratio(long count, int total) {
        return total == 0 ? "n/a" : String.format(Locale.ROOT, "%d/%d (%.2f%%)", count, total, count * 100.0 / total);
    }
}
