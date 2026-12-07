package com.example.login_detection.ml;

import com.example.login_detection.ml.AccountBehaviorModel.Behavior;
import com.example.login_detection.ml.AccountBehaviorModel.Example;
import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/** Evaluates the addition of simulated account history to the trusted-device model. */
public final class MlAccountBehaviorComparison {
    private record Pair(Example example, Scored baseline, Scored candidate) {
    }

    private MlAccountBehaviorComparison() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            throw new IllegalArgumentException("Usage: MlAccountBehaviorComparison <v2 dataset directory>");
        }
        Path path = Path.of(args[0]);
        List<Row> train = read(path, "train");
        List<Row> validation = read(path, "validation");
        List<Row> test = read(path, "test");
        MlTrainingEvaluation.checkDisjoint(train, validation, test);

        var baseline = TrustedDeviceFeatureModel.fit(train);
        var candidate = AccountBehaviorModel.fit(train);
        List<Pair> validationScores = score(validation, 2026120802L, 2026120902L, baseline, candidate);
        double baselineThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(Pair::baseline).toList(), MlTrainingEvaluation.MAX_VALIDATION_FPR);
        double candidateThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(Pair::candidate).toList(), MlTrainingEvaluation.MAX_VALIDATION_FPR);
        List<Pair> testScores = score(test, 2026120803L, 2026120903L, baseline, candidate);

        System.out.println("Synthetic account-behavior comparison on paired cases.");
        System.out.println("Both models use the same v2 synthetic accounts and trust assignments.");
        System.out.println("7D adds the share of simulated past logins in the current 4-hour bucket and on the current device.");
        System.out.println("Scoreable rows simulate 5–40 prior confirmed events; missing current device has frequency zero.");
        System.out.println("An ordinary account may have a legitimate schedule change (12%) or a device change "
                + "(8% by default, 65% new browser, 23% IP shift).");
        System.out.println("Within each trust group, half the context-mimic cases receive planted low frequencies, "
                + "overlapping the range for legitimate changes.");
        System.out.println("Other mimic cases use the same frequency distributions as ordinary accounts. "
                + "Behavior group and intent are retained only for reporting.");
        System.out.printf(Locale.ROOT, "%n5D cutoff %.17g%n7D cutoff %.17g%n", baselineThreshold, candidateThreshold);
        System.out.println("Each cutoff maximizes recall under a 5% validation FPR constraint. Test was scored afterward.");
        printGroup("Validation", validationScores, pair -> true, baselineThreshold, candidateThreshold);
        printGroup("Held-out test", testScores, pair -> true, baselineThreshold, candidateThreshold);
        printGroup("Context mimic — all", testScores, pair -> pair.example().behavior() == Behavior.MIMIC_SHIFTED
                || pair.example().behavior() == Behavior.MIMIC_ALIGNED, baselineThreshold, candidateThreshold);
        printGroup("Context mimic — shifted frequencies", testScores,
                pair -> pair.example().behavior() == Behavior.MIMIC_SHIFTED, baselineThreshold, candidateThreshold);
        printGroup("Context mimic — shifted, trusted device", testScores,
                pair -> pair.example().behavior() == Behavior.MIMIC_SHIFTED && pair.example().device().trusted(),
                baselineThreshold, candidateThreshold);
        printGroup("Context mimic — aligned frequencies", testScores,
                pair -> pair.example().behavior() == Behavior.MIMIC_ALIGNED, baselineThreshold, candidateThreshold);
        printGroup("Repeated failures", testScores,
                pair -> pair.example().device().row().scenario().equals("REPEATED_FAILURES"),
                baselineThreshold, candidateThreshold);
        printGroup("Ambiguous failures", testScores,
                pair -> pair.example().device().row().scenario().equals("AMBIGUOUS_FAILURES"),
                baselineThreshold, candidateThreshold);
        for (Behavior behavior : List.of(Behavior.ORDINARY, Behavior.SCHEDULE_CHANGE,
                Behavior.DEVICE_CHANGE, Behavior.SCHEDULE_AND_DEVICE_CHANGE)) {
            printGroup("Normal — " + behavior, testScores, pair -> pair.example().device().row().label() == 0
                    && pair.example().behavior() == behavior, baselineThreshold, candidateThreshold);
        }
        System.out.println("\nSynthetic results depend on the planted scenario mix and do not estimate live performance.");
        System.out.println("Unscored cases are shown separately. These thresholds do not govern authentication.");
    }

    private static List<Row> read(Path path, String split) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(path.resolve(split + ".csv")), split, "synthetic-v2");
    }

    private static List<Pair> score(
            List<Row> rows, long deviceSeed, long behaviorSeed, IsolationForestModel baseline, IsolationForestModel candidate
    ) {
        return AccountBehaviorModel.overlay(TrustedDeviceFeatureModel.overlay(rows, deviceSeed), behaviorSeed)
                .stream()
                .map(example -> new Pair(example,
                        score(baseline, example.device().withDeviceFeature()),
                        score(candidate, example.withBehaviorFeatures())))
                .toList();
    }

    private static Scored score(IsolationForestModel model, Row row) {
        return new Scored(row, row.vector() == null ? null : model.score(row.vector()));
    }

    private static void printGroup(
            String title, List<Pair> scores, Predicate<Pair> filter, double baselineThreshold, double candidateThreshold
    ) {
        var group = scores.stream().filter(filter).toList();
        System.out.println("\n" + title + " (n=" + group.size() + ")");
        print("5D", MlTrainingEvaluation.counts(group.stream().map(Pair::baseline).toList(), baselineThreshold));
        print("7D", MlTrainingEvaluation.counts(group.stream().map(Pair::candidate).toList(), candidateThreshold));
    }

    private static void print(String model, MlTrainingEvaluation.Counts c) {
        System.out.printf(Locale.ROOT, "  %s  TP=%d FP=%d TN=%d FN=%d FPR=%s Recall=%s Unscored normal=%d suspicious=%d%n",
                model, c.tp(), c.fp(), c.tn(), c.fn(), percent(c.fpr()), percent(c.recall()),
                c.unknownNormal(), c.unknownAttack());
    }

    private static String percent(double value) {
        return Double.isNaN(value) ? "n/a" : String.format(Locale.ROOT, "%.2f%%", 100 * value);
    }
}
