package com.example.login_detection.ml;

import com.example.login_detection.ml.MlOtpFailureComparison.OtpCase;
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
import java.util.stream.IntStream;

/** Synthetic comparison of two login-time ages for a currently verified device. */
public final class MlTrustedDeviceAgeComparison {
    private static final int V8_WIDTH = 9;
    private static final long DAY = 24 * 60 * 60L;
    private static final long ENROLLMENT_HORIZON = 365 * DAY;
    private static final long MFA_HORIZON = 30 * DAY;
    private static final long TRAINING_AGE_SEED = 2026122201L;
    private static final long EVALUATION_SALT = 0x61C83937CE745A2BL;
    private static final double FPR_LIMIT = .035;
    private static final double RECENT_ENROLLMENT_SHARE = .25;

    private enum Profile {
        TRAIN(0L, MlOtpFailureComparison.Profile.TRAINING, .22, .36),
        STRONG(2026122209L, MlOtpFailureComparison.Profile.STRONG, .17, .48),
        WEAK(2026122241L, MlOtpFailureComparison.Profile.WEAK, .27, .20);

        final long seed;
        final MlOtpFailureComparison.Profile otp;
        final double ambientStaleShare;
        final double mimicShift;

        Profile(long seed, MlOtpFailureComparison.Profile otp, double ambientStaleShare, double mimicShift) {
            this.seed = seed;
            this.otp = otp;
            this.ambientStaleShare = ambientStaleShare;
            this.mimicShift = mimicShift;
        }
    }

    private enum AgeContext {
        RECENT_ENROLLMENT,
        RECENT_RENEWAL,
        AMBIENT_STALE,
        PLANTED_STALE
    }

    private enum Inputs {
        V8, ENROLLMENT_ONLY, LAST_MFA_ONLY, V9;

        double[] features(Example example) {
            double[] base = example.otp().v8Vector(example.row());
            return switch (this) {
                case V8 -> base;
                case ENROLLMENT_ONLY -> append(base, normalizedAge(example.enrollment(), ENROLLMENT_HORIZON));
                case LAST_MFA_ONLY -> append(base, normalizedAge(example.lastMfa(), MFA_HORIZON));
                case V9 -> vector(base, example.enrollment(), example.lastMfa());
            };
        }
    }

    private record Example(OtpCase otp, Row row, AgeContext context, long enrollment, long lastMfa) {
        boolean mimic() {
            return Cohort.CONTEXT_MIMIC.name().equals(row.scenario());
        }

        boolean noPriorFailureSignal() {
            return otp.failures() == 0 && otp.v7().otherAccounts() == 0;
        }
    }

    private record Model(String name, Inputs inputs, LabeledLoginRiskModel predictor) {
        List<Scored> score(List<Example> examples) {
            return examples.stream()
                    .map(row -> new Scored(row.row(), predictor.score(inputs.features(row))))
                    .toList();
        }
    }

    private record Evaluation(String name, List<Scored> scores, double cutoff) {
    }

    private MlTrustedDeviceAgeComparison() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 3) {
            throw new IllegalArgumentException("Usage: MlTrustedDeviceAgeComparison <labeled-fit.csv> "
                    + "<fresh evaluation parent> <strong|weak>");
        }
        Profile profile = switch (args[2].toLowerCase(Locale.ROOT)) {
            case "strong" -> Profile.STRONG;
            case "weak" -> Profile.WEAK;
            default -> throw new IllegalArgumentException("Expected the strong or weak evaluation profile");
        };
        var baseTrain = read(Path.of(args[0]), "train");
        Path evaluation = MlBenchmarkDatasetGenerator.generate(Path.of(args[1]), profile.seed);
        var baseValidation = read(evaluation.resolve("validation.csv"), "validation");
        var baseTest = read(evaluation.resolve("test.csv"), "test");
        MlTrainingEvaluation.checkDisjoint(baseTrain, baseValidation, baseTest);

        var training = trainingCases(baseTrain);
        var models = List.of(
                new Model("V8 unchanged fit", Inputs.V8, MlOtpFailureComparison.fit(baseTrain)),
                new Model("V8 matched fit", Inputs.V8, train(training, Inputs.V8)),
                new Model("V9", Inputs.V9, train(training, Inputs.V9))
        );
        var ablations = List.of(
                new Model("Enrollment only", Inputs.ENROLLMENT_ONLY, train(training, Inputs.ENROLLMENT_ONLY)),
                new Model("Last MFA only", Inputs.LAST_MFA_ONLY, train(training, Inputs.LAST_MFA_ONLY))
        );

        var seeds = new SplittableRandom(profile.seed ^ EVALUATION_SALT);
        var validation = evaluationCases(baseValidation, profile, seeds.split());
        var validationScores = models.stream().map(model -> calibrate(model, validation)).toList();
        var validationAblations = ablations.stream().map(model -> calibrate(model, validation)).toList();

        // All operating cutoffs are fixed before scoring the independently generated test cases.
        var test = evaluationCases(baseTest, profile, seeds.split());
        List<Evaluation> testScores = IntStream.range(0, models.size())
                .mapToObj(i -> new Evaluation(models.get(i).name(), models.get(i).score(test),
                        validationScores.get(i).cutoff())).toList();

        System.out.println("SYNTHETIC ONLY: V8 scores vs two additional time-since-event features in V9.");
        System.out.println("Only paired, complete-history examples on a verified device enter the rate denominators. "
                + "Other cases lack one or both age observations and can use the unchanged V8 fit.");
        System.out.println("V8 matched fit, V9, and the validation-only ablations fit the same trusted labeled cases.");
        System.out.println("Age features are bounded log transforms of time since device enrollment and its last "
                + "successful email MFA, capped at 365 and 30 days respectively.");
        System.out.println("Simulated devices have last MFA no earlier than enrollment. Recently enrolled devices "
                + "can have coincident enrollment and MFA; renewed devices can have a much earlier enrollment.");
        printProfile(Profile.TRAIN);
        printProfile(profile);
        System.out.println("Planted and legitimate stale ages share the same 15–30 day MFA distribution. "
                + "Non-planted context mimics sample ages in the same way as normal logins.");
        System.out.printf(Locale.ROOT, "Fresh evaluation seed %d. Complete trusted rows train=%d/%d, validation=%d/%d, test=%d/%d.%n",
                profile.seed, training.size(), baseTrain.size(), validation.size(), baseValidation.size(),
                test.size(), baseTest.size());
        long hardControls = training.stream().filter(row -> row.mimic() && row.noPriorFailureSignal()
                && row.context() != AgeContext.PLANTED_STALE).count();
        System.out.printf(Locale.ROOT, "Matched training contains %d context mimics with ambient ages "
                + "and zero previous OTP and other-account failure indicators.%n", hardControls);
        System.out.printf(Locale.ROOT, "Operating thresholds: maximize validation recall at FPR <= %.2f%%.%n",
                100 * FPR_LIMIT);
        report("Validation", validation, validationScores, row -> true);
        report("Validation-only feature ablations", validation, validationAblations, row -> true);
        report("Held-out test", test, testScores, row -> true);
        report("Trusted context mimic — all", test, testScores, Example::mimic);
        report("Trusted context mimic — planted stale MFA", test, testScores,
                row -> row.mimic() && row.context() == AgeContext.PLANTED_STALE);
        report("Trusted context mimic — ambient ages, zero OTP and other-account failures", test, testScores,
                row -> row.mimic() && row.noPriorFailureSignal() && row.context() != AgeContext.PLANTED_STALE);
        report("Normal — recent enrollment", test, testScores,
                row -> row.row().label() == 0 && row.context() == AgeContext.RECENT_ENROLLMENT);
        report("Normal — legitimate stale MFA", test, testScores,
                row -> row.row().label() == 0 && row.context() == AgeContext.AMBIENT_STALE);

        var retrospective = matchedRoc(testScores);
        System.out.println("\nRetrospective ROC: maximal common exact FP budget under 3.5%, without splitting score ties. "
                + "Held-out labels determine this descriptive point only, never an operating cutoff.");
        report("Retrospective matched FPR", test, retrospective, row -> true);
        report("Trusted context mimic at that ROC point", test, retrospective, Example::mimic);
        System.out.println("\nThese synthetic ages and rates do not establish real-world efficacy.");
    }

    static LabeledLoginRiskModel fit(List<Row> rows) {
        return train(trainingCases(rows), Inputs.V9);
    }

    static double[] vector(double[] v8, long enrollmentAgeSeconds, long lastMfaAgeSeconds) {
        if (v8 == null || v8.length != V8_WIDTH) {
            throw new IllegalArgumentException("Expected nine complete V8 features");
        }
        if (enrollmentAgeSeconds < 0 || lastMfaAgeSeconds < 0 || lastMfaAgeSeconds > enrollmentAgeSeconds) {
            throw new IllegalArgumentException("Trusted device requires nonnegative, chronologically consistent ages");
        }
        double[] extended = Arrays.copyOf(v8, V8_WIDTH + 2);
        extended[V8_WIDTH] = normalizedAge(enrollmentAgeSeconds, ENROLLMENT_HORIZON);
        extended[V8_WIDTH + 1] = normalizedAge(lastMfaAgeSeconds, MFA_HORIZON);
        return extended;
    }

    private static double[] append(double[] base, double value) {
        double[] extended = Arrays.copyOf(base, base.length + 1);
        extended[base.length] = value;
        return extended;
    }

    private static double normalizedAge(long seconds, long horizon) {
        return Math.log1p(Math.min(seconds, horizon)) / Math.log1p(horizon);
    }

    private static LabeledLoginRiskModel train(List<Example> training, Inputs inputs) {
        return LabeledLoginRiskModel.fit(training.stream().map(inputs::features).toArray(double[][]::new),
                training.stream().mapToInt(row -> row.row().label()).toArray());
    }

    private static List<Example> trainingCases(List<Row> rows) {
        return ageOverlay(MlOtpFailureComparison.trainingCases(rows), Profile.TRAIN, TRAINING_AGE_SEED);
    }

    private static List<Example> evaluationCases(List<Row> rows, Profile profile, SplittableRandom seeds) {
        return ageOverlay(MlOtpFailureComparison.evaluationCases(rows, profile.otp, seeds.split()),
                profile, seeds.nextLong());
    }

    private static List<Example> ageOverlay(List<OtpCase> rows, Profile profile, long seed) {
        var random = new SplittableRandom(seed);
        return rows.stream()
                .filter(row -> row.v7().example().device().trusted() && row.v7().example().device().row().vector() != null)
                .map(row -> simulate(row, profile, random))
                .toList();
    }

    private static Example simulate(OtpCase otp, Profile profile, SplittableRandom random) {
        Row row = otp.v7().base();
        boolean mimic = Cohort.CONTEXT_MIMIC.name().equals(row.scenario());
        boolean planted = random.nextDouble() < (mimic ? profile.mimicShift : 0);
        double ambient = random.nextDouble();
        if (planted || ambient < profile.ambientStaleShare) {
            return new Example(otp, row, planted ? AgeContext.PLANTED_STALE : AgeContext.AMBIENT_STALE,
                    logUniform(random, MFA_HORIZON, ENROLLMENT_HORIZON), random.nextLong(15 * DAY, MFA_HORIZON));
        }
        if (ambient < profile.ambientStaleShare + RECENT_ENROLLMENT_SHARE) {
            long enrollment = logUniform(random, 10, 7 * DAY);
            long mfa = random.nextDouble() < .65 ? enrollment : random.nextLong(enrollment + 1);
            return new Example(otp, row, AgeContext.RECENT_ENROLLMENT, enrollment, mfa);
        }
        long enrollment = logUniform(random, 7 * DAY, ENROLLMENT_HORIZON);
        long mfa = logUniform(random, 3600, Math.min(15 * DAY, enrollment));
        return new Example(otp, row, AgeContext.RECENT_RENEWAL, enrollment, mfa);
    }

    private static long logUniform(SplittableRandom random, long min, long max) {
        return Math.round(Math.exp(random.nextDouble(Math.log(min), Math.log(max))));
    }

    private static List<Row> read(Path file, String split) throws IOException {
        return MlTrainingEvaluation.parse(Files.readAllBytes(file), split, "synthetic-v2");
    }

    private static Evaluation calibrate(Model model, List<Example> validation) {
        var scores = model.score(validation);
        return new Evaluation(model.name(), scores, MlTrainingEvaluation.selectThreshold(scores, FPR_LIMIT));
    }

    private static void printProfile(Profile profile) {
        System.out.printf(Locale.ROOT, "%s: %.0f%% ambient stale age, %.0f%% additional planted context-mimic stale age; "
                        + "%.0f%% ambient recent enrollment.%n",
                profile, 100 * profile.ambientStaleShare, 100 * profile.mimicShift, 100 * RECENT_ENROLLMENT_SHARE);
    }

    private static List<Evaluation> matchedRoc(List<Evaluation> models) {
        var normal = models.stream().map(model -> model.scores().stream()
                .filter(row -> row.row().label() == 0).map(Scored::score)
                .sorted(Comparator.reverseOrder()).toList()).toList();
        int commonBudget = (int) Math.floor(normal.getFirst().size() * FPR_LIMIT);
        while (commonBudget > 0 && splitsTie(normal, commonBudget)) {
            commonBudget--;
        }
        int budget = commonBudget;
        return IntStream.range(0, models.size()).mapToObj(i -> new Evaluation(models.get(i).name(),
                models.get(i).scores(), Math.nextUp(normal.get(i).get(budget)))).toList();
    }

    private static boolean splitsTie(List<List<Double>> normal, int count) {
        return normal.stream().anyMatch(scores -> scores.get(count - 1).equals(scores.get(count)));
    }

    private static void report(String name, List<Example> rows, List<Evaluation> models, Predicate<Example> filter) {
        var selected = IntStream.range(0, rows.size()).filter(i -> filter.test(rows.get(i))).boxed().toList();
        System.out.printf(Locale.ROOT, "%n%s (n=%d)%n", name, selected.size());
        for (Evaluation model : models) {
            Counts c = MlTrainingEvaluation.counts(selected.stream().map(model.scores()::get).toList(), model.cutoff());
            System.out.printf(Locale.ROOT, "  %-17s TP=%d FP=%d TN=%d FN=%d FPR=%s Recall=%s cutoff=%.17g%n",
                    model.name(), c.tp(), c.fp(), c.tn(), c.fn(), percent(c.fpr()), percent(c.recall()), model.cutoff());
        }
    }

    private static String percent(double value) {
        return Double.isNaN(value) ? "n/a" : String.format(Locale.ROOT, "%.2f%%", 100 * value);
    }
}
