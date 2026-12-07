package com.example.login_detection.ml;

import com.example.login_detection.ml.MlTrainingEvaluation.Counts;
import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/** Compares frozen and retrained models on the same synthetic validation and test cases. */
public final class MlModelComparison {
    private static final double V1_ORIGINAL_THRESHOLD = 0.6356066830505185;

    private MlModelComparison() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 2) {
            throw new IllegalArgumentException("Usage: MlModelComparison <v1 train.csv> <v2 dataset directory>");
        }
        List<Row> baselineTrain = read(Path.of(args[0]), "train", "synthetic-v1");
        Path dataset = Path.of(args[1]);
        List<Row> candidateTrain = read(dataset.resolve("train.csv"), "train", "synthetic-v2");
        List<Row> validation = read(dataset.resolve("validation.csv"), "validation", "synthetic-v2");
        List<Row> test = read(dataset.resolve("test.csv"), "test", "synthetic-v2");
        MlTrainingEvaluation.checkDisjoint(baselineTrain, candidateTrain, validation, test);

        var baseline = MlTrainingEvaluation.fitTrainingRows(baselineTrain);
        var candidate = MlTrainingEvaluation.fitTrainingRows(candidateTrain);
        var baselineValidation = MlTrainingEvaluation.score(baseline, validation);
        var candidateValidation = MlTrainingEvaluation.score(candidate, validation);
        double baselineThreshold = MlTrainingEvaluation.selectThreshold(
                baselineValidation, MlTrainingEvaluation.MAX_VALIDATION_FPR);
        double candidateThreshold = MlTrainingEvaluation.selectThreshold(
                candidateValidation, MlTrainingEvaluation.MAX_VALIDATION_FPR);

        // Score test cases only after both thresholds are fixed.
        var baselineTest = MlTrainingEvaluation.score(baseline, test);
        var candidateTest = MlTrainingEvaluation.score(candidate, test);

        System.out.println("Synthetic comparison. Both models score the same cases.");
        System.out.println("Thresholds selected on validation maximize recall with FPR <= 5%.");
        System.out.println("Higher scores indicate more unusual feature combinations.");
        printModel("V1 with original threshold", V1_ORIGINAL_THRESHOLD, baselineValidation, baselineTest);
        printModel("V1 recalibrated", baselineThreshold, baselineValidation, baselineTest);
        printModel("V2 retrained", candidateThreshold, candidateValidation, candidateTest);
    }

    private static List<Row> read(Path file, String split, String source) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(file), split, source);
    }

    private static void printModel(String name, double threshold, List<Scored> validation, List<Scored> test) {
        System.out.printf(Locale.ROOT, "%n%s | threshold %s%n", name, threshold);
        printCounts("Validation", MlTrainingEvaluation.counts(validation, threshold));
        printCounts("Test", MlTrainingEvaluation.counts(test, threshold));
        for (String scenario : test.stream().map(scored -> scored.row().scenario()).distinct().sorted().toList()) {
            List<Scored> group = test.stream().filter(scored -> scenario.equals(scored.row().scenario())).toList();
            printCounts("  " + scenario, MlTrainingEvaluation.counts(group, threshold));
        }
    }

    private static void printCounts(String name, Counts counts) {
        System.out.printf(Locale.ROOT,
                "%s: TP=%d FP=%d TN=%d FN=%d FPR=%s Recall=%s Unscored normal=%d suspicious=%d%n",
                name, counts.tp(), counts.fp(), counts.tn(), counts.fn(),
                percentage(counts.fpr()), percentage(counts.recall()), counts.unknownNormal(), counts.unknownAttack());
    }

    private static String percentage(double value) {
        return Double.isNaN(value) ? "n/a" : String.format(Locale.ROOT, "%.2f%%", value * 100);
    }
}
