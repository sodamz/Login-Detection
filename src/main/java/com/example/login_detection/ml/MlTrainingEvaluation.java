package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;

/** Offline synthetic experiment only. Does not change login/authentication policy. */
public final class MlTrainingEvaluation {
    static final String HEADER = "source,split,case_id,user_id,scenario,label,"
            + "failedAttemptsLast10Minutes,secondsSincePreviousAttempt,"
            + "verifiedHistoryCount,hasVerifiedHistory,newIp,newUserAgent";
    static final double MAX_VALIDATION_FPR = 0.05;
    record Row(String id, String user, String scenario, int label, double[] vector) {}
    record Scored(Row row, Double score) {}
    record Counts(int tp, int fp, int tn, int fn, int unknownNormal, int unknownAttack) {
        int eligible() { return tp + fp + tn + fn; }
        double precision() { return ratio(tp, tp + fp); }
        double recall() { return ratio(tp, tp + fn); }
        double fpr() { return ratio(fp, fp + tn); }
        double f1() { return ratio(2 * tp, 2 * tp + fp + fn); }
    }

    public static void main(String[] args) throws Exception {
        Path dir = datasetDirectory(args);
        // Read each input exactly once; report hashes describe these exact bytes.
        Map<String, byte[]> inputs = new LinkedHashMap<>();
        for (String split : List.of("train", "validation", "test"))
            inputs.put(split, Files.readAllBytes(dir.resolve(split + ".csv")));
        List<Row> train = parse(inputs.get("train"), "train");
        List<Row> validation = parse(inputs.get("validation"), "validation");
        List<Row> test = parse(inputs.get("test"), "test");
        checkDisjoint(train, validation, test);
        requireBothClasses(validation, "validation");
        requireBothClasses(test, "test");

        IsolationForestModel model = fitTrainingRows(train);
        List<Scored> validationScores = score(model, validation);
        double threshold = selectThreshold(validationScores, MAX_VALIDATION_FPR);
        // Threshold is frozen BEFORE test scoring. No test-dependent tuning.
        List<Scored> testScores = score(model, test);
        StringBuilder report = new StringBuilder();
        report.append("SYNTHETIC ONLY: not real-world performance evidence.\n")
                .append("Model: educational Java Isolation Forest; trees=200, sampleSize=256, seed=42\n")
                .append("Features: failures, log1p(seconds), newIp, newUserAgent\n")
                .append("Selection: maximize validation recall subject to validation FPR <= 5%.\n")
                .append("Tie-break: lower FPR, then higher threshold. Prediction: score >= threshold.\n")
                .append("No operational risk levels or blocking policy are set by this experiment.\n")
                .append("Training rows: ").append(train.size()).append('\n')
                .append("Threshold (full precision): ").append(Double.toString(threshold)).append('\n');
        for (var entry : inputs.entrySet()) report.append(entry.getKey()).append(".csv SHA-256: ")
                .append(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(entry.getValue())))
                .append('\n');
        appendMetrics(report, "VALIDATION", counts(validationScores, threshold));
        appendMetrics(report, "TEST", counts(testScores, threshold));
        report.append("\nTEST BY SCENARIO (same frozen threshold)\n");
        for (String scenario : test.stream().map(Row::scenario).distinct().sorted().toList()) {
            Counts c = counts(testScores.stream().filter(s -> s.row.scenario.equals(scenario)).toList(), threshold);
            report.append(String.format(Locale.ROOT,
                    "%s: TP=%d FP=%d TN=%d FN=%d unknownNormal=%d unknownAttack=%d%n",
                    scenario, c.tp, c.fp, c.tn, c.fn, c.unknownNormal, c.unknownAttack));
        }
        report.append("\nUnknown cases are excluded from ML metrics, NOT counted as normal or correct.\n")
                .append("5% is a validation selection constraint, not a guaranteed test/production FPR.\n")
                .append("Labels/scenario/IDs/source/split were NOT model inputs.\n")
                .append("Stolen-password mimic overlaps normal behavior; these features cannot reliably separate it.\n")
                .append("No end-to-end latency measured by this offline experiment.\n")
                .append("Do not tune on these test results; use a new held-out test for later development.\n");
        Path out = Files.createTempDirectory(dir, "evaluation-");
        Files.writeString(out.resolve("report.txt"), report, StandardCharsets.UTF_8);
        writePredictions(out.resolve("validation-predictions.csv"), validationScores, threshold);
        writePredictions(out.resolve("test-predictions.csv"), testScores, threshold);
        System.out.print(report);
        System.out.println("Saved to: " + out.toAbsolutePath());
    }

    static IsolationForestModel fitTrainingRows(List<Row> train) {
        if (train.size() < 2 || train.stream().anyMatch(r -> r.label != 0 || r.vector == null))
            throw new IllegalArgumentException("Train requires at least two normal, complete-history rows only.");
        return IsolationForestModel.fit(
                train.stream().map(Row::vector).toArray(double[][]::new), 200, 256, 42);
    }

    private static Path datasetDirectory(String[] args) throws IOException {
        if (args.length == 1) return Path.of(args[0]).toAbsolutePath();
        if (args.length > 1) throw new IllegalArgumentException("Supply one dataset directory (quote paths with spaces).");
        Path parent = Path.of("data");
        if (Files.isDirectory(parent)) {
            try (var stream = Files.list(parent)) {
                List<Path> candidates = stream.filter(Files::isDirectory)
                        .filter(p -> List.of("train", "validation", "test").stream()
                                .allMatch(s -> Files.isRegularFile(p.resolve(s + ".csv"))))
                        .sorted().toList();
                if (candidates.size() == 1) return candidates.getFirst().toAbsolutePath();
                throw new IllegalArgumentException("Expected one dataset in data/. Set IntelliJ Program arguments to the exact directory. Found: " + candidates);
            }
        }
        throw new IllegalArgumentException("No data/ in working directory. Set Program arguments to your dataset directory.");
    }

    // This strict reader supports the generator's unquoted CSV schema, not arbitrary CSV.
    static List<Row> parse(byte[] bytes, String expectedSplit) {
        return parse(bytes, expectedSplit, "synthetic-v1");
    }

    static List<Row> parse(byte[] bytes, String expectedSplit, String expectedSource) {
        List<String> lines = new String(bytes, StandardCharsets.UTF_8).lines().toList();
        if (lines.isEmpty() || !lines.getFirst().equals(HEADER))
            throw new IllegalArgumentException(expectedSplit + ": unexpected CSV header");
        List<Row> rows = new ArrayList<>();
        for (int i = 1; i < lines.size(); i++) {
            try {
                String line = lines.get(i);
                String[] c = line.split(",", -1);
                if (c.length != 12 || line.contains("\"") || Arrays.stream(c).anyMatch(s -> !s.equals(s.strip())))
                    throw new IllegalArgumentException("Expected 12 unquoted fields without padding");
                if (!c[0].equals(expectedSource) || !c[1].equals(expectedSplit))
                    throw new IllegalArgumentException("Wrong source or split");
                for (int n : new int[]{2, 3, 4})
                    if (!c[n].matches("[A-Za-z0-9_-]+")) throw new IllegalArgumentException("Invalid metadata field");
                int label = Integer.parseInt(c[5]);
                if (label != 0 && label != 1) throw new IllegalArgumentException("Label must be 0 or 1");
                long failures = nonnegative(c[6]), history = nonnegative(c[8]);
                Long seconds = c[7].isEmpty() ? null : nonnegative(c[7]);
                boolean known = bool(c[9]);
                Boolean ip = c[10].isEmpty() ? null : bool(c[10]);
                Boolean ua = c[11].isEmpty() ? null : bool(c[11]);
                if (known != (history > 0)) throw new IllegalArgumentException("Inconsistent verified history");
                if (!known && (ip != null || ua != null)) throw new IllegalArgumentException("Novelty requires verified history");
                if (seconds != null && seconds > 600 && failures > 0)
                    throw new IllegalArgumentException("Failures within 10 minutes conflict with previous-attempt interval");
                var features = new LoginFeaturesResponse(null, null, failures, seconds, history, known, ip, ua);
                rows.add(new Row(c[2], c[3], c[4], label, LoginFeatureVector.from(features).orElse(null)));
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException(expectedSplit + ": CSV line " + (i + 1) + ": " + ex.getMessage(), ex);
            }
        }
        if (rows.isEmpty()) throw new IllegalArgumentException(expectedSplit + ": no rows");
        return List.copyOf(rows);
    }

    private static long nonnegative(String value) {
        long result = Long.parseLong(value);
        if (result < 0) throw new IllegalArgumentException("Negative number");
        return result;
    }
    private static boolean bool(String value) {
        return switch (value) {
            case "true" -> true;
            case "false" -> false;
            default -> throw new IllegalArgumentException("Expected true/false: " + value);
        };
    }
    @SafeVarargs
    static void checkDisjoint(List<Row>... splits) {
        Set<String> ids = new HashSet<>(), users = new HashSet<>();
        for (List<Row> split : splits) for (Row r : split) {
            if (!ids.add(r.id) || !users.add(r.user))
                throw new IllegalArgumentException("Duplicate case/user ID in synthetic independent-user dataset: " + r.id);
        }
    }
    private static void requireBothClasses(List<Row> rows, String name) {
        for (int label = 0; label <= 1; label++) {
            final int wanted = label;
            if (rows.stream().noneMatch(r -> r.vector != null && r.label == wanted))
                throw new IllegalArgumentException(name + ": both labels required among scoreable cases");
        }
    }
    static List<Scored> score(IsolationForestModel model, List<Row> rows) {
        return rows.stream().map(r -> new Scored(r, r.vector == null ? null : model.score(r.vector))).toList();
    }

    static double selectThreshold(List<Scored> validation, double maxFpr) {
        if (!Double.isFinite(maxFpr) || maxFpr < 0 || maxFpr > 1)
            throw new IllegalArgumentException("Invalid FPR constraint");
        if (validation.stream().noneMatch(s -> s.score != null && s.row.label == 0)
                || validation.stream().noneMatch(s -> s.score != null && s.row.label == 1))
            throw new IllegalArgumentException("Both scoreable validation classes required");
        TreeSet<Double> candidates = new TreeSet<>();
        for (Scored s : validation) if (s.score != null) {
            if (!Double.isFinite(s.score)) throw new IllegalArgumentException("Non-finite score");
            candidates.add(s.score);
        }
        // Also allow predicting no anomalies if every non-empty prediction violates the constraint.
        candidates.add(Math.nextUp(candidates.last()));
        double best = candidates.last();
        Counts bestCounts = counts(validation, best);
        for (double candidate : candidates) {
            Counts c = counts(validation, candidate);
            if (c.fpr() <= maxFpr && (c.tp > bestCounts.tp
                    || c.tp == bestCounts.tp && (c.fp < bestCounts.fp
                    || c.fp == bestCounts.fp && candidate > best))) {
                best = candidate;
                bestCounts = c;
            }
        }
        return best;
    }
    static Counts counts(List<Scored> rows, double threshold) {
        int tp = 0, fp = 0, tn = 0, fn = 0, un = 0, ua = 0;
        for (Scored s : rows) {
            if (s.score == null) { if (s.row.label == 1) ua++; else un++; }
            else if (s.score >= threshold) { if (s.row.label == 1) tp++; else fp++; }
            else { if (s.row.label == 1) fn++; else tn++; }
        }
        return new Counts(tp, fp, tn, fn, un, ua);
    }
    private static double ratio(int numerator, int denominator) {
        return denominator == 0 ? Double.NaN : (double) numerator / denominator;
    }
    private static String percent(double value) {
        return Double.isNaN(value) ? "N/A" : String.format(Locale.ROOT, "%.2f%%", value * 100);
    }
    private static void appendMetrics(StringBuilder out, String title, Counts c) {
        out.append('\n').append(title).append('\n')
                .append("Scored=").append(c.eligible()).append("; INSUFFICIENT_DATA=")
                .append(c.unknownNormal + c.unknownAttack).append(" (normal=").append(c.unknownNormal)
                .append(", attack=").append(c.unknownAttack).append(")\n")
                .append(String.format(Locale.ROOT, "TP=%d FP=%d TN=%d FN=%d%n", c.tp, c.fp, c.tn, c.fn))
                .append("Precision=").append(percent(c.precision())).append(" Recall=").append(percent(c.recall()))
                .append(" F1=").append(percent(c.f1())).append(" FPR=").append(percent(c.fpr())).append('\n')
                .append("Targets (90% precision/recall/F1, <=5% FPR): ")
                .append(c.precision() >= .9 && c.recall() >= .9 && c.f1() >= .9 && c.fpr() <= .05
                        ? "MET on this split only\n" : "NOT MET\n");
    }
    private static void writePredictions(Path path, List<Scored> rows, double threshold) throws IOException {
        StringBuilder csv = new StringBuilder("case_id,scenario,label,score,prediction,threshold\n");
        for (Scored s : rows) csv.append(s.row.id).append(',').append(s.row.scenario).append(',')
                .append(s.row.label).append(',').append(s.score == null ? "" : s.score.toString()).append(',')
                .append(s.score == null ? "INSUFFICIENT_DATA" : s.score >= threshold ? "ANOMALY" : "NORMAL")
                .append(',').append(Double.toString(threshold)).append('\n');
        Files.writeString(path, csv, StandardCharsets.UTF_8);
    }
}
