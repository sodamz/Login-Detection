package com.example.login_detection.ml;

import com.example.login_detection.ml.AccountBehaviorModel.Example;
import com.example.login_detection.ml.MlTrainingEvaluation.Counts;
import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/** Compares labeled training with the existing forests on independently generated synthetic cases. */
public final class MlLabeledLoginComparison {
    private static final long TRAIN_DEVICE_SEED = 2026121001L;
    private static final long TRAIN_BEHAVIOR_SEED = 2026121002L;

    private record ComparisonRow(Example context, Scored v3, Scored v4, Scored candidate) {}

    private MlLabeledLoginComparison() {}

    public static void main(String[] args) throws IOException {
        if (args.length < 3 || args.length > 4) {
            throw new IllegalArgumentException(
                    "Usage: MlLabeledLoginComparison <original normal train.csv> <labeled train.csv> "
                            + "<fresh evaluation folder> [validation false-positive rate limit]");
        }
        double validationLimit = args.length == 4 ? Double.parseDouble(args[3]) : MlTrainingEvaluation.MAX_VALIDATION_FPR;
        var normalTraining = read(Path.of(args[0]), "train");
        var labeledTraining = read(Path.of(args[1]), "train");
        var evaluation = Path.of(args[2]);
        var validation = read(evaluation.resolve("validation.csv"), "validation");
        var test = read(evaluation.resolve("test.csv"), "test");
        MlTrainingEvaluation.checkDisjoint(normalTraining, labeledTraining, validation, test);

        var v3 = TrustedDeviceFeatureModel.fit(normalTraining);
        var v4 = AccountBehaviorModel.fit(normalTraining);
        var candidate = fit(labeledTraining);
        var validationScores = score(validation, 2026121101L, 2026121102L, v3, v4, candidate);
        double v3Threshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(ComparisonRow::v3).toList(), validationLimit);
        double v4Threshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(ComparisonRow::v4).toList(), validationLimit);
        double candidateThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(ComparisonRow::candidate).toList(), validationLimit);
        // A disjoint test is scored after all three cutoffs have been fixed.
        var testScores = score(test, 2026121201L, 2026121202L, v3, v4, candidate);

        System.out.println("Synthetic benchmark. Device and behavior differences include simulated assumptions.");
        System.out.println("The classifier receives seven feature values and training labels, never a scenario name.");
        System.out.printf(Locale.ROOT, "Cutoffs maximize validation recall under the same %.2f%% validation FPR constraint.%n",
                validationLimit * 100);
        System.out.printf(Locale.ROOT, "V3 threshold %.17g | V4 threshold %.17g | candidate threshold %.17g%n",
                v3Threshold, v4Threshold, candidateThreshold);
        report("Validation", validationScores, row -> true, v3Threshold, v4Threshold, candidateThreshold);
        report("Held-out test", testScores, row -> true, v3Threshold, v4Threshold, candidateThreshold);
        report("Context mimic", testScores, row -> cohort(row, "CONTEXT_MIMIC"),
                v3Threshold, v4Threshold, candidateThreshold);
        report("Context mimic — trusted device", testScores,
                row -> cohort(row, "CONTEXT_MIMIC") && row.context().device().trusted(),
                v3Threshold, v4Threshold, candidateThreshold);
        report("Context mimic — trusted device and aligned behavior", testScores,
                row -> row.context().behavior() == AccountBehaviorModel.Behavior.MIMIC_ALIGNED
                        && row.context().device().trusted(),
                v3Threshold, v4Threshold, candidateThreshold);
        report("Repeated failures", testScores, row -> cohort(row, "REPEATED_FAILURES"),
                v3Threshold, v4Threshold, candidateThreshold);
        report("Ambiguous failures", testScores, row -> cohort(row, "AMBIGUOUS_FAILURES"),
                v3Threshold, v4Threshold, candidateThreshold);
        report("Normal new browser", testScores, row -> cohort(row, "NEW_BROWSER_SAME_IP"),
                v3Threshold, v4Threshold, candidateThreshold);
        System.out.println("Unscored cases are omitted from precision, recall and false-positive rate.");
    }

    static LabeledLoginRiskModel fit(List<Row> rows) {
        var labeled = examples(rows, TRAIN_DEVICE_SEED, TRAIN_BEHAVIOR_SEED).stream()
                .map(Example::withBehaviorFeatures)
                .filter(row -> row.vector() != null)
                .toList();
        return LabeledLoginRiskModel.fit(labeled.stream().map(Row::vector).toArray(double[][]::new),
                labeled.stream().mapToInt(Row::label).toArray());
    }

    private static List<Row> read(Path path, String split) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(path), split, "synthetic-v2");
    }

    private static List<Example> examples(List<Row> rows, long deviceSeed, long historySeed) {
        return AccountBehaviorModel.overlay(TrustedDeviceFeatureModel.overlay(rows, deviceSeed), historySeed);
    }

    private static List<ComparisonRow> score(
            List<Row> rows, long deviceSeed, long historySeed,
            IsolationForestModel v3, IsolationForestModel v4, LabeledLoginRiskModel candidate
    ) {
        return examples(rows, deviceSeed, historySeed).stream().map(example -> {
            Row base = example.device().withDeviceFeature();
            Row withBehavior = example.withBehaviorFeatures();
            if (base.vector() == null) {
                Scored unscored = new Scored(base, null);
                return new ComparisonRow(example, unscored, unscored, unscored);
            }
            return new ComparisonRow(example,
                    new Scored(base, v3.score(base.vector())),
                    new Scored(withBehavior, v4.score(withBehavior.vector())),
                    new Scored(withBehavior, candidate.score(withBehavior.vector())));
        }).toList();
    }

    private static boolean cohort(ComparisonRow row, String name) {
        return row.context().device().row().scenario().equals(name);
    }

    private static void report(
            String name, List<ComparisonRow> rows, Predicate<ComparisonRow> filter,
            double v3Threshold, double v4Threshold, double candidateThreshold
    ) {
        var selected = rows.stream().filter(filter).toList();
        System.out.printf(Locale.ROOT, "%n%s (n=%d)%n", name, selected.size());
        print("V3", MlTrainingEvaluation.counts(selected.stream().map(ComparisonRow::v3).toList(), v3Threshold));
        print("V4", MlTrainingEvaluation.counts(selected.stream().map(ComparisonRow::v4).toList(), v4Threshold));
        print("Candidate", MlTrainingEvaluation.counts(selected.stream().map(ComparisonRow::candidate).toList(), candidateThreshold));
    }

    private static void print(String model, Counts c) {
        boolean bothClasses = c.tp() + c.fn() > 0 && c.fp() + c.tn() > 0;
        System.out.printf(Locale.ROOT,
                "  %-9s TP=%d FP=%d TN=%d FN=%d FPR=%s Recall=%s Precision=%s Unscored=%d/%d%n",
                model, c.tp(), c.fp(), c.tn(), c.fn(), percent(c.fpr()), percent(c.recall()),
                bothClasses ? percent(c.precision()) : "n/a", c.unknownNormal(), c.unknownAttack());
    }

    private static String percent(double value) {
        return Double.isNaN(value) ? "n/a" : String.format(Locale.ROOT, "%.2f%%", value * 100);
    }
}
