package com.example.login_detection.ml;

import com.example.login_detection.ml.MlCrossAccountFailureComparison.Observation;
import com.example.login_detection.ml.MlTrainingEvaluation.Counts;
import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;
import com.example.login_detection.ml.TrustedDeviceFeatureModel.Cohort;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.SplittableRandom;
import java.util.function.Predicate;

/** Paired synthetic ablation of earlier failed email-code comparisons on the same account. */
public final class MlOtpFailureComparison {
    private static final int V7_WIDTH = 8;
    private static final double VALIDATION_FPR_LIMIT = .035;
    private static final double AMBIENT_SINGLE_SHARE = .09;
    private static final long TRAIN_DEVICE_SEED = 2026121001L;
    private static final long TRAIN_BEHAVIOR_SEED = 2026121002L;
    private static final long TRAIN_ACTIVITY_SEED = 2026122001L;
    private static final long TRAIN_OTP_SEED = 2026122101L;
    private static final long EVALUATION_OVERLAY_SALT = 0x4B2A9E0F6C81537DL;

    enum Profile {
        TRAINING(0L, .04, .34, .28, .18),
        STRONG(2026122109L, .045, .48, .34, .24),
        WEAK(2026122141L, .08, .17, .15, .12);

        final long evaluationSeed;
        final double ambientBurst;
        final double mimicActivity;
        final double repeatedActivity;
        final double ambiguousActivity;

        Profile(
                long evaluationSeed, double ambientBurst, double mimicActivity,
                double repeatedActivity, double ambiguousActivity
        ) {
            this.evaluationSeed = evaluationSeed;
            this.ambientBurst = ambientBurst;
            this.mimicActivity = mimicActivity;
            this.repeatedActivity = repeatedActivity;
            this.ambiguousActivity = ambiguousActivity;
        }

        double plantedShare(Cohort cohort) {
            return switch (cohort) {
                case CONTEXT_MIMIC -> mimicActivity;
                case REPEATED_FAILURES -> repeatedActivity;
                case AMBIGUOUS_FAILURES -> ambiguousActivity;
                default -> 0;
            };
        }
    }

    record OtpCase(Observation v7, boolean planted, int failures) {
        double[] baselineVector(Row row) {
            return MlCrossAccountFailureComparison.vector(row.vector(), v7.otherAccounts());
        }

        double[] v8Vector(Row row) {
            return vector(baselineVector(row), failures);
        }
    }

    private record Pair(OtpCase context, Scored baseline, Scored candidate) {
    }

    private record MatchedRocPoint(int falsePositives, int normalCases, double baseline, double candidate) {
    }

    private MlOtpFailureComparison() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 3) {
            throw new IllegalArgumentException("Usage: MlOtpFailureComparison <labeled-fit.csv> "
                    + "<fresh evaluation output parent> <strong|weak>");
        }
        Profile profile = switch (args[2].toLowerCase(Locale.ROOT)) {
            case "strong" -> Profile.STRONG;
            case "weak" -> Profile.WEAK;
            default -> throw new IllegalArgumentException("Expected the strong or weak evaluation profile");
        };
        var training = read(Path.of(args[0]), "train");
        Path evaluation = MlBenchmarkDatasetGenerator.generate(Path.of(args[1]), profile.evaluationSeed);
        var validation = read(evaluation.resolve("validation.csv"), "validation");
        var test = read(evaluation.resolve("test.csv"), "test");
        MlTrainingEvaluation.checkDisjoint(training, validation, test);

        var baseline = MlCrossAccountFailureComparison.fit(training);
        var candidate = fit(training);
        var evaluationSeeds = new SplittableRandom(profile.evaluationSeed ^ EVALUATION_OVERLAY_SALT);
        var validationScores = score(validation, profile, evaluationSeeds.split(), baseline, candidate);
        double baselineThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(Pair::baseline).toList(), VALIDATION_FPR_LIMIT);
        double candidateThreshold = MlTrainingEvaluation.selectThreshold(
                validationScores.stream().map(Pair::candidate).toList(), VALIDATION_FPR_LIMIT);
        // The held-out scores never select or adjust either threshold.
        var testScores = score(test, profile, evaluationSeeds.split(), baseline, candidate);

        System.out.println("SYNTHETIC ONLY: paired V7 vs V8. Both fit the same labeled cases and logistic model family.");
        System.out.println("The candidate receives one additional feature: wrong email-code comparisons on this account "
                + "in the previous 30 minutes, transformed as count / (count + 3).");
        System.out.println("The OTP count is sampled independently of the existing feature values within each cohort. "
                + "Scoring does not read cohort names or labels.");
        printProfile(Profile.TRAINING);
        printProfile(profile);
        System.out.printf(Locale.ROOT, "Benign bursts and planted activity share a 1–4 wrong-comparison distribution. "
                + "Other cases have a %.0f%% chance of one ambient mistake.%n", 100 * AMBIENT_SINGLE_SHARE);
        System.out.println("This overlay represents a hypothetical prior email verification history; neither observed "
                + "history nor deployed traffic rates were used.");
        System.out.printf(Locale.ROOT, "Fresh base and overlay seed: %d. Shared labeled fit: %d/%d complete rows.%n",
                profile.evaluationSeed, training.stream().filter(row -> row.vector() != null).count(), training.size());
        System.out.printf(Locale.ROOT, "Equal validation FPR target %.2f%%. V7 cutoff %.17g | V8 cutoff %.17g%n",
                100 * VALIDATION_FPR_LIMIT, baselineThreshold, candidateThreshold);

        report("Validation", validationScores, row -> true, baselineThreshold, candidateThreshold);
        report("Held-out test", testScores, row -> true, baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device", testScores, MlOtpFailureComparison::trustedMimic,
                baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device, planted OTP activity", testScores,
                row -> trustedMimic(row) && row.context().planted(), baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device, zero prior OTP failures", testScores,
                row -> trustedMimic(row) && row.context().failures() == 0, baselineThreshold, candidateThreshold);
        report("Context mimic — trusted device, zero OTP and zero other-account failures", testScores,
                row -> trustedMimic(row) && row.context().failures() == 0 && row.context().v7().otherAccounts() == 0,
                baselineThreshold, candidateThreshold);
        report("Normal — password typo", testScores, row -> cohort(row, Cohort.PASSWORD_TYPOS),
                baselineThreshold, candidateThreshold);
        report("Normal — with prior OTP mistakes", testScores,
                row -> row.baseline().row().label() == 0 && row.context().failures() > 0,
                baselineThreshold, candidateThreshold);
        report("Normal — zero prior OTP failures", testScores,
                row -> row.baseline().row().label() == 0 && row.context().failures() == 0,
                baselineThreshold, candidateThreshold);
        report("Repeated failures", testScores, row -> cohort(row, Cohort.REPEATED_FAILURES),
                baselineThreshold, candidateThreshold);
        report("Ambiguous failures", testScores, row -> cohort(row, Cohort.AMBIGUOUS_FAILURES),
                baselineThreshold, candidateThreshold);

        var roc = retrospectiveMatch(testScores);
        System.out.printf(Locale.ROOT, "%nRetrospective ROC point: %d/%d false positives for both models (%.2f%%). "
                        + "This describes the held-out ranking after the fact. It does not select either operating cutoff.%n",
                roc.falsePositives(), roc.normalCases(), 100.0 * roc.falsePositives() / roc.normalCases());
        report("Held-out retrospective matched FPR", testScores, row -> true, roc.baseline(), roc.candidate());
        report("Trusted context mimic at the retrospective point", testScores, MlOtpFailureComparison::trustedMimic,
                roc.baseline(), roc.candidate());
        System.out.println("\nUnscored cases remain outside rate denominators. Synthetic results depend on prior "
                + "OTP incidence and do not establish live detection or false-positive rates.");
    }

    static LabeledLoginRiskModel fit(List<Row> rows) {
        var training = trainingCases(rows).stream()
                .filter(row -> row.v7().example().device().row().vector() != null)
                .toList();
        return LabeledLoginRiskModel.fit(training.stream()
                        .map(row -> row.v8Vector(row.v7().base())).toArray(double[][]::new),
                training.stream().mapToInt(row -> row.v7().example().device().row().label()).toArray());
    }

    static List<OtpCase> trainingCases(List<Row> rows) {
        var v7 = MlCrossAccountFailureComparison.overlay(rows, TRAIN_DEVICE_SEED, TRAIN_BEHAVIOR_SEED, TRAIN_ACTIVITY_SEED);
        return otpOverlay(v7, Profile.TRAINING, TRAIN_OTP_SEED);
    }

    static List<OtpCase> evaluationCases(List<Row> rows, Profile profile, SplittableRandom seeds) {
        var v7 = MlCrossAccountFailureComparison.overlay(rows, seeds.nextLong(), seeds.nextLong(), seeds.nextLong());
        return otpOverlay(v7, profile, seeds.nextLong());
    }

    static double[] vector(double[] existing8D, long recentOtpFailures) {
        if (existing8D == null || existing8D.length != V7_WIDTH) {
            throw new IllegalArgumentException("Expected eight complete V7 features");
        }
        if (recentOtpFailures < 0) {
            throw new IllegalArgumentException("Email verification failure count cannot be negative");
        }
        double[] expanded = Arrays.copyOf(existing8D, V7_WIDTH + 1);
        expanded[V7_WIDTH] = recentOtpFailures / (recentOtpFailures + 3.0);
        return expanded;
    }

    private static List<OtpCase> otpOverlay(List<Observation> rows, Profile profile, long seed) {
        var random = new SplittableRandom(seed);
        return rows.stream().map(row -> {
            var cohort = Cohort.valueOf(row.scenario());
            boolean planted = random.nextDouble() < profile.plantedShare(cohort);
            int count;
            if (planted || random.nextDouble() < profile.ambientBurst) {
                count = 1 + Math.min(random.nextInt(4), random.nextInt(4));
            } else {
                count = random.nextDouble() < AMBIENT_SINGLE_SHARE ? 1 : 0;
            }
            return new OtpCase(row, planted, count);
        }).toList();
    }

    private static List<Pair> score(
            List<Row> rows, Profile profile, SplittableRandom seeds,
            LabeledLoginRiskModel baseline, LabeledLoginRiskModel candidate
    ) {
        return evaluationCases(rows, profile, seeds).stream().map(context -> {
            Row row = context.v7().base();
            if (row.vector() == null) {
                var unscored = new Scored(row, null);
                return new Pair(context, unscored, unscored);
            }
            double[] base = context.baselineVector(row);
            return new Pair(context, new Scored(row, baseline.score(base)),
                    new Scored(row, candidate.score(vector(base, context.failures()))));
        }).toList();
    }

    private static List<Row> read(Path file, String split) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(file), split, "synthetic-v2");
    }

    private static boolean cohort(Pair row, Cohort cohort) {
        return cohort.name().equals(row.context().v7().scenario());
    }

    private static boolean trustedMimic(Pair row) {
        return cohort(row, Cohort.CONTEXT_MIMIC) && row.context().v7().example().device().trusted();
    }

    private static void printProfile(Profile profile) {
        System.out.printf(Locale.ROOT, "%s assumptions: ambient OTP burst %.1f%%; "
                        + "planted activity in context mimic %.0f%%, repeated failure %.0f%%, ambiguous failure %.0f%%.%n",
                profile, 100 * profile.ambientBurst, 100 * profile.mimicActivity,
                100 * profile.repeatedActivity, 100 * profile.ambiguousActivity);
    }

    private static MatchedRocPoint retrospectiveMatch(List<Pair> rows) {
        var normal = rows.stream().filter(row -> row.baseline().row().label() == 0
                && row.baseline().score() != null && row.candidate().score() != null).toList();
        var baseline = normal.stream().map(row -> row.baseline().score()).sorted(Comparator.reverseOrder()).toList();
        var candidate = normal.stream().map(row -> row.candidate().score()).sorted(Comparator.reverseOrder()).toList();
        int budget = (int) Math.floor(normal.size() * VALIDATION_FPR_LIMIT);
        while (budget > 0 && (splitsTie(baseline, budget) || splitsTie(candidate, budget))) {
            budget--;
        }
        // The lowest threshold excluding the next negative permits maximum recall at this exact FP budget.
        return new MatchedRocPoint(budget, normal.size(),
                Math.nextUp(baseline.get(budget)), Math.nextUp(candidate.get(budget)));
    }

    private static boolean splitsTie(List<Double> ordered, int budget) {
        return ordered.get(budget - 1).equals(ordered.get(budget));
    }

    private static void report(
            String title, List<Pair> rows, Predicate<Pair> predicate, double baselineThreshold, double candidateThreshold
    ) {
        var group = rows.stream().filter(predicate).toList();
        System.out.printf(Locale.ROOT, "%n%s (n=%d)%n", title, group.size());
        print("V7", MlTrainingEvaluation.counts(group.stream().map(Pair::baseline).toList(), baselineThreshold));
        print("V8", MlTrainingEvaluation.counts(group.stream().map(Pair::candidate).toList(), candidateThreshold));
    }

    private static void print(String model, Counts counts) {
        System.out.printf(Locale.ROOT, "  %s TP=%d FP=%d TN=%d FN=%d FPR=%s Recall=%s Unscored=%d/%d%n",
                model, counts.tp(), counts.fp(), counts.tn(), counts.fn(), percent(counts.fpr()),
                percent(counts.recall()), counts.unknownNormal(), counts.unknownAttack());
    }

    private static String percent(double fraction) {
        return Double.isNaN(fraction) ? "n/a" : String.format(Locale.ROOT, "%.2f%%", 100 * fraction);
    }
}
