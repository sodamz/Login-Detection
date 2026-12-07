package com.example.login_detection.ml;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Random;
import java.util.SplittableRandom;

/** Generates independent synthetic feature snapshots for an offline login detection benchmark. */
public final class MlBenchmarkDatasetGenerator {
    private static final String SOURCE = "synthetic-v2";

    private MlBenchmarkDatasetGenerator() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 1 || args.length > 2) {
            throw new IllegalArgumentException("Usage: MlBenchmarkDatasetGenerator <output-parent-directory> [base-seed]");
        }

        Path parent = Path.of(args[0]);
        Path output = args.length == 1
                ? generate(parent, SOURCE, 2026120701L, 2026120702L, 2026120703L)
                : generate(parent, Long.parseLong(args[1]));
        System.out.println("Saved synthetic benchmark to: " + output);
    }

    /** Creates a reproducible alternative dataset in an ID namespace specific to its base seed. */
    public static Path generate(Path parent, long baseSeed) throws IOException {
        var splitSeeds = new SplittableRandom(baseSeed);
        String namespace = SOURCE + "-seed-" + Long.toUnsignedString(baseSeed);
        return generate(parent, namespace, splitSeeds.nextLong(), splitSeeds.nextLong(), splitSeeds.nextLong());
    }

    private static Path generate(
            Path parent,
            String namespace,
            long trainingSeed,
            long validationSeed,
            long testSeed
    ) throws IOException {
        parent = parent.toAbsolutePath();
        Files.createDirectories(parent);
        Path output = Files.createTempDirectory(parent, SOURCE + "-");

        write(output, namespace, "train", trainingSeed);
        write(output, namespace, "validation", validationSeed);
        write(output, namespace, "test", testSeed);

        Files.writeString(output.resolve("README.txt"), """
                SYNTHETIC LOGIN BENCHMARK v2

                The rows describe hypothetical feature snapshots from independent fake accounts.
                Train contains 3,600 normal cases with verified history.
                Validation and test each contain 1,200 cases:
                  700 normal and 440 suspicious cases with verified history
                  30 normal and 30 suspicious cases without verified history

                Normal cases include short relogins, a new browser on the same IP,
                ordinary IP changes, and password typos. The suspicious cohorts
                include repeated failures, overlapping failure patterns and matching context.
                Matching-context cases share the usual-login distribution, and the two cold-start
                cohorts share a distribution. These overlaps reflect limits of the feature set.

                The label records the assigned synthetic scenario (0 normal, 1 suspicious).
                Use only the features in LoginFeatureVector for fitting and scoring.
                Blank fields represent unavailable values. Report unscoreable cases separately.
                Choose any threshold on validation and measure its performance on the separate test split.
                The sampling proportions and results do not estimate live login frequencies or performance.
                """, StandardCharsets.UTF_8);
        return output;
    }

    private static void write(Path output, String namespace, String split, long seed) throws IOException {
        var random = new Random(seed);
        var examples = new ArrayList<Example>();
        for (Scenario scenario : Scenario.values()) {
            int count = "train".equals(split) ? scenario.trainingRows : scenario.evaluationRows;
            for (int i = 0; i < count; i++) {
                examples.add(new Example(scenario, sample(scenario, random)));
            }
        }
        Collections.shuffle(examples, random);

        Path file = output.resolve(split + ".csv");
        try (var writer = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            writer.write(MlTrainingEvaluation.HEADER);
            writer.write('\n');
            String prefix = namespace + "-" + split;
            for (int i = 0; i < examples.size(); i++) {
                Example example = examples.get(i);
                Features features = example.features();
                int index = i + 1;
                writer.write(String.join(",",
                        SOURCE, split, prefix + "-case-" + index, prefix + "-user-" + index,
                        example.scenario().name(), Integer.toString(example.scenario().label),
                        Integer.toString(features.failures()), cell(features.seconds()),
                        Integer.toString(features.verifiedHistory()), Boolean.toString(features.verifiedHistory() > 0),
                        cell(features.newIp()), cell(features.newUserAgent())));
                writer.write('\n');
            }
        }
        System.out.println(file.getFileName() + ": " + examples.size() + " rows");
    }

    private static Features sample(Scenario scenario, Random random) {
        return switch (scenario) {
            // Matching context deliberately shares a feature distribution with normal logins.
            case USUAL, CONTEXT_MIMIC -> ordinary(random, ordinaryInterval(random), false, false);
            case SHORT_RELOGIN -> ordinary(random, sampleInterval(random, 45, 1.10, 600), false, false);
            case NEW_BROWSER_SAME_IP -> ordinary(random, ordinaryInterval(random), false, true);
            case BENIGN_IP_SHIFT -> ordinary(random, ordinaryInterval(random), true, random.nextDouble() < 0.20);
            case PASSWORD_TYPOS -> typos(random);
            case REPEATED_FAILURES -> known(random, 2 + random.nextInt(8) + random.nextInt(10),
                    sampleInterval(random, 30, 0.95, 600), random.nextDouble() < 0.26, random.nextDouble() < 0.27);
            case AMBIGUOUS_FAILURES -> random.nextBoolean() ? typos(random)
                    : known(random, 1 + random.nextInt(3), sampleInterval(random, 130, 0.95, 600),
                            random.nextDouble() < 0.12, random.nextDouble() < 0.16);
            case COLD_NORMAL, COLD_SUSPICIOUS -> coldStart(random);
        };
    }

    private static Features ordinary(Random random, long seconds, boolean newIp, boolean newUserAgent) {
        int failures = seconds <= 600 && random.nextDouble() < 0.09 ? 1 : 0;
        return known(random, failures, seconds, newIp, newUserAgent);
    }

    private static Features typos(Random random) {
        int failures = 1;
        while (failures < 5 && random.nextDouble() < 0.42) {
            failures++;
        }
        return known(random, failures, sampleInterval(random, 42, 1.1, 600),
                random.nextDouble() < 0.09, random.nextDouble() < 0.13);
    }

    private static Features known(Random random, int failures, long seconds, boolean newIp, boolean newUserAgent) {
        return new Features(failures, seconds, 1 + random.nextInt(80), newIp, newUserAgent);
    }

    private static Features coldStart(Random random) {
        int failures = random.nextDouble() < 0.75 ? 0 : 1 + random.nextInt(5);
        Long seconds = failures == 0 ? null : sampleInterval(random, 70, 1.1, 600);
        return new Features(failures, seconds, 0, null, null);
    }

    // A mixture includes quick returns, logins during the same day and longer gaps.
    private static long ordinaryInterval(Random random) {
        double band = random.nextDouble();
        if (band < 0.18) {
            return sampleInterval(random, 70, 1.05, 172800);
        }
        if (band < 0.60) {
            return sampleInterval(random, 1800, 1.12, 172800);
        }
        return sampleInterval(random, 26000, 1.0, 172800);
    }

    private static long sampleInterval(Random random, long median, double spread, long limit) {
        long seconds = Math.round(median * StrictMath.exp(random.nextGaussian() * spread));
        return Math.clamp(seconds, 1, limit);
    }

    private static String cell(Object value) {
        return value == null ? "" : value.toString();
    }

    private enum Scenario {
        USUAL(0, 1450, 220),
        SHORT_RELOGIN(0, 650, 130),
        NEW_BROWSER_SAME_IP(0, 600, 130),
        BENIGN_IP_SHIFT(0, 450, 110),
        PASSWORD_TYPOS(0, 450, 110),
        REPEATED_FAILURES(1, 0, 150),
        AMBIGUOUS_FAILURES(1, 0, 150),
        CONTEXT_MIMIC(1, 0, 140),
        COLD_NORMAL(0, 0, 30),
        COLD_SUSPICIOUS(1, 0, 30);

        private final int label;
        private final int trainingRows;
        private final int evaluationRows;

        Scenario(int label, int trainingRows, int evaluationRows) {
            this.label = label;
            this.trainingRows = trainingRows;
            this.evaluationRows = evaluationRows;
        }
    }

    private record Example(Scenario scenario, Features features) {
    }

    private record Features(
            int failures,
            Long seconds,
            int verifiedHistory,
            Boolean newIp,
            Boolean newUserAgent
    ) {
    }
}
