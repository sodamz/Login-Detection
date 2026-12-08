package com.example.login_detection.ml;

import com.example.login_detection.ml.MlDeviceConsistencyComparison.Case;
import com.example.login_detection.ml.MlDeviceConsistencyComparison.Profile;
import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.MlTrainingEvaluation.Scored;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.SplittableRandom;
import java.util.function.Predicate;

/**
 * Chooses the ML step-up cutoffs used by {@link MlStepUpPolicy} and measures the resulting login policy on
 * independent synthetic logins.
 *
 * Untrusted devices always receive an email step-up from the rules, so the ML score can only change the outcome
 * of trusted-device logins that the rules would allow. Cutoffs are therefore chosen on that population:
 * at most {@value #STEP_UP_RATE_LIMIT} of its normal logins may receive an ML step-up, and at most
 * {@value #NOTIFY_RATE_LIMIT} may trigger a new-login notification (the step-up logins included).
 * A third cutoff, at {@value #SINGLE_MISMATCH_RATE}, decides whether a single fingerprint mismatch asks for a
 * second factor (rules-v6).
 * Calibration and evaluation use disjoint seeds and the deployed V8/V9 fits.
 */
public final class MlStepUpCalibration {
    static final double STEP_UP_RATE_LIMIT = .05;
    static final double NOTIFY_RATE_LIMIT = .15;
    static final double SINGLE_MISMATCH_RATE = .30;
    static final int SEEDS_PER_PROFILE = 5;
    private static final long CALIBRATION_BASE_SEED = 7_500_000_001L;
    private static final long EVALUATION_BASE_SEED = 7_600_000_001L;
    private static final long SALT = 0x3C6EF372FE94F82BL;

    record Cutoffs(double v9, double v8, double notifyV9, double notifyV8, double mismatchV9, double mismatchV8,
                   int population) {
    }

    /**
     * RULES_FP_ML_FAILURES adds the rules-v5 step-up on recent password failures. The synthetic logins do not say
     * which failures were typos of the real password, so it treats none as one: the worst case for normal users.
     * RULES_V6 also lets a single fingerprint mismatch through unless the behaviour score reaches the
     * single-mismatch cutoff (or there is no score). Remembering several verified values per attribute is not
     * simulated: the synthetic mismatch counts do not model users alternating between known values.
     */
    private enum Policy { RULES, RULES_FINGERPRINT, RULES_FINGERPRINT_ML, RULES_FP_ML_FAILURES, RULES_V6 }

    private enum Outcome { ALLOWED, NOTIFIED, STEP_UP, BLOCKED }

    private record Login(Case c, Double v8Score, Double v9Score) {
        int failures() {
            return (int) c.row().vector()[0];
        }

        boolean newIp() {
            return c.row().vector()[2] == 1;
        }

        boolean newUserAgent() {
            return c.row().vector()[3] == 1;
        }

        boolean trusted() {
            return c.otp().v7().example().device().trusted();
        }

        /** Mirrors RuleDetectionService for a login with verified history. */
        Outcome rules() {
            int score = (failures() >= 5 ? 60 : failures() >= 3 ? 30 : 0)
                    + (newIp() ? 20 : 0) + (newUserAgent() ? 20 : 0);
            if (score >= 60) return Outcome.BLOCKED;
            if (score >= 30 || !trusted()) return Outcome.STEP_UP;
            return Outcome.ALLOWED;
        }

        boolean rulesAllowTrusted() {
            return trusted() && rules() == Outcome.ALLOWED;
        }

        /** The behaviour model the app routes this login to: V9 with device ages, otherwise V8. */
        Double routedScore() {
            return c.trustedComplete() ? v9Score : v8Score;
        }

        boolean usesV9() {
            return c.trustedComplete();
        }

        Outcome outcome(Policy policy, Cutoffs cutoffs) {
            Outcome base = rules();
            if (base != Outcome.ALLOWED || policy == Policy.RULES) return base;
            if (policy == Policy.RULES_V6) {
                if (c.mismatches() >= 2) return Outcome.STEP_UP;
                if (c.mismatches() == 1 && (routedScore() == null
                        || routedScore() >= (usesV9() ? cutoffs.mismatchV9() : cutoffs.mismatchV8()))) {
                    return Outcome.STEP_UP;
                }
            } else if (c.mismatches() > 0) {
                return Outcome.STEP_UP;
            }
            if ((policy == Policy.RULES_FP_ML_FAILURES || policy == Policy.RULES_V6) && failures() > 0) {
                return Outcome.STEP_UP;
            }
            if (policy == Policy.RULES_FINGERPRINT || routedScore() == null) return Outcome.ALLOWED;
            if (routedScore() >= (usesV9() ? cutoffs.v9() : cutoffs.v8())) return Outcome.STEP_UP;
            if (routedScore() >= (usesV9() ? cutoffs.notifyV9() : cutoffs.notifyV8())) return Outcome.NOTIFIED;
            return Outcome.ALLOWED;
        }

        /** An attacker is stopped when blocked, or when stepped up without access to the mailbox. */
        boolean stopped(Outcome outcome) {
            return outcome == Outcome.BLOCKED || outcome == Outcome.STEP_UP && !c.emailAccess();
        }
    }

    private MlStepUpCalibration() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2 || args.length > 3) {
            throw new IllegalArgumentException("Usage: MlStepUpCalibration <labeled-fit.csv> <fresh data parent> "
                    + "[seeds per profile, default 5]");
        }
        int seedCount = args.length == 3 ? Integer.parseInt(args[2]) : SEEDS_PER_PROFILE;
        var train = MlTrainingEvaluation.parse(Files.readAllBytes(Path.of(args[0])), "train", "synthetic-v2");
        var v8 = MlOtpFailureComparison.fit(train);
        var v9 = MlTrustedDeviceAgeComparison.fit(train);
        Path parent = Path.of(args[1]);

        Cutoffs cutoffs = calibrate(train, v8, v9, parent, seedCount);

        System.out.println("SYNTHETIC ONLY: ML step-up cutoffs for trusted-device logins the rules would allow.");
        System.out.printf(Locale.ROOT, "Calibration: %d seeds per profile (WEAK, STRONG), %d rule-allowed trusted logins. "
                + "Target: ML step-up for at most %.1f%% and a notification or step-up for at most %.1f%% "
                + "of their normal logins.%n",
                seedCount, cutoffs.population(), 100 * STEP_UP_RATE_LIMIT, 100 * NOTIFY_RATE_LIMIT);
        System.out.printf(Locale.ROOT, "%s step-up cutoff = %.17g%n", LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, cutoffs.v9());
        System.out.printf(Locale.ROOT, "%s step-up cutoff = %.17g%n", LoginMlScorer.OTP_FAILURE_MODEL_VERSION, cutoffs.v8());
        System.out.printf(Locale.ROOT, "%s notify cutoff = %.17g%n", LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, cutoffs.notifyV9());
        System.out.printf(Locale.ROOT, "%s notify cutoff = %.17g%n", LoginMlScorer.OTP_FAILURE_MODEL_VERSION, cutoffs.notifyV8());
        System.out.printf(Locale.ROOT, "%s single-mismatch cutoff = %.17g%n", LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, cutoffs.mismatchV9());
        System.out.printf(Locale.ROOT, "%s single-mismatch cutoff = %.17g%n", LoginMlScorer.OTP_FAILURE_MODEL_VERSION, cutoffs.mismatchV8());

        // The cutoffs are fixed above; the evaluation logins come from separate seeds.
        var evaluation = logins(parent, train, v8, v9, EVALUATION_BASE_SEED, seedCount);
        report("All scoreable held-out logins", evaluation, login -> true, cutoffs);
        report("Trusted-device logins", evaluation, Login::trusted, cutoffs);
        report("Trusted context mimic", evaluation, login -> login.c().trustedMimic(), cutoffs);
        report("Trusted context mimic - fingerprint fully spoofed", evaluation,
                login -> login.c().trustedMimic() && login.c().mismatches() == 0, cutoffs);
        report("Normal - single password typo", evaluation, login -> login.c().singleTypo(), cutoffs);
        takeover(evaluation, cutoffs);
        network(evaluation, cutoffs);
        typing(evaluation, cutoffs);
        System.out.println("\nThese synthetic rates do not establish real-world efficacy or step-up frequency.");
    }

    /** Recomputes the cutoffs MlStepUpPolicy uses by default; MlStepUpPolicyTests checks they still agree. */
    static Cutoffs calibrate(List<Row> train, Path parent) throws IOException {
        return calibrate(train, MlOtpFailureComparison.fit(train), MlTrustedDeviceAgeComparison.fit(train),
                parent, SEEDS_PER_PROFILE);
    }

    private static Cutoffs calibrate(List<Row> train, LabeledLoginRiskModel v8, LabeledLoginRiskModel v9,
                                     Path parent, int seedCount) throws IOException {
        var calibration = logins(parent, train, v8, v9, CALIBRATION_BASE_SEED, seedCount);
        var population = calibration.stream().filter(Login::rulesAllowTrusted).toList();
        var v9Population = population.stream().filter(Login::usesV9).toList();
        // In the app V8 scores trusted devices without age data (registered before V9). The simulation gives every
        // trusted device ages, so V8 is calibrated on the same logins as if their ages were unavailable.
        return new Cutoffs(
                cutoff(v9Population, Login::v9Score, STEP_UP_RATE_LIMIT),
                cutoff(population, Login::v8Score, STEP_UP_RATE_LIMIT),
                cutoff(v9Population, Login::v9Score, NOTIFY_RATE_LIMIT),
                cutoff(population, Login::v8Score, NOTIFY_RATE_LIMIT),
                cutoff(v9Population, Login::v9Score, SINGLE_MISMATCH_RATE),
                cutoff(population, Login::v8Score, SINGLE_MISMATCH_RATE),
                population.size());
    }

    private static List<Login> logins(Path parent, List<Row> train, LabeledLoginRiskModel v8, LabeledLoginRiskModel v9,
                                      long baseSeed, int seedCount) throws IOException {
        var logins = new ArrayList<Login>();
        for (Profile profile : List.of(Profile.WEAK, Profile.STRONG)) {
            for (int index = 0; index < seedCount; index++) {
                long seed = baseSeed + 1000L * index + profile.ordinal();
                Path data = MlBenchmarkDatasetGenerator.generate(parent, seed);
                var rows = new ArrayList<Row>();
                rows.addAll(MlTrainingEvaluation.parse(Files.readAllBytes(data.resolve("validation.csv")),
                        "validation", "synthetic-v2"));
                rows.addAll(MlTrainingEvaluation.parse(Files.readAllBytes(data.resolve("test.csv")),
                        "test", "synthetic-v2"));
                MlTrainingEvaluation.checkDisjoint(train, rows);
                var cases = MlDeviceConsistencyComparison.evaluationCases(rows, profile, new SplittableRandom(seed ^ SALT));
                for (Case c : cases) {
                    if (c.row().vector() == null) continue;
                    double[] v8Vector = c.otp().v8Vector(c.row());
                    Double v9Score = c.trustedComplete()
                            ? v9.score(MlDeviceConsistencyComparison.v9Vector(c.age())) : null;
                    logins.add(new Login(c, v8.score(v8Vector), v9Score));
                }
            }
        }
        return logins;
    }

    private static double cutoff(List<Login> logins, java.util.function.Function<Login, Double> score, double rate) {
        if (logins.stream().noneMatch(login -> login.c().row().label() == 0)
                || logins.stream().noneMatch(login -> login.c().row().label() == 1)) {
            return Double.POSITIVE_INFINITY;
        }
        return MlTrainingEvaluation.selectThreshold(
                logins.stream().map(login -> new Scored(login.c().row(), score.apply(login))).toList(),
                rate);
    }

    private static void report(String name, List<Login> logins, Predicate<Login> filter, Cutoffs cutoffs) {
        var selected = logins.stream().filter(filter).toList();
        System.out.printf(Locale.ROOT, "%n%s (n=%d)%n", name, selected.size());
        for (Policy policy : Policy.values()) {
            int attacks = 0, stopped = 0, warned = 0, normal = 0, stepUp = 0, notified = 0, blocked = 0;
            for (Login login : selected) {
                Outcome outcome = login.outcome(policy, cutoffs);
                if (login.c().row().label() == 1) {
                    attacks++;
                    if (login.stopped(outcome)) stopped++;
                    // A notification only helps when the attacker cannot delete it from the victim's mailbox.
                    else if (outcome == Outcome.NOTIFIED && !login.c().emailAccess()) warned++;
                } else {
                    normal++;
                    if (outcome == Outcome.STEP_UP) stepUp++;
                    if (outcome == Outcome.NOTIFIED) notified++;
                    if (outcome == Outcome.BLOCKED) blocked++;
                }
            }
            System.out.printf(Locale.ROOT, "  %-20s attacks stopped=%d/%d (%s), missed but victim notified=%d "
                            + "| normal step-up=%d/%d (%s) notified=%d (%s) blocked=%d%n",
                    policy, stopped, attacks, percent(stopped, attacks), warned, stepUp, normal,
                    percent(stepUp, normal), notified, percent(notified, normal), blocked);
        }
    }

    /**
     * What a missed attacker can do after the login, under RULES_V6. The second factor is an emailed code, so an
     * attacker who also controls the victim's mailbox passes a step-up and can then change the password or email
     * (both need a code from the current mailbox). One without the mailbox keeps only the session.
     */
    private static void takeover(List<Login> logins, Cutoffs cutoffs) {
        int attacks = 0, entered = 0, takeover = 0, notified = 0;
        for (Login login : logins) {
            if (login.c().row().label() != 1) continue;
            attacks++;
            Outcome outcome = login.outcome(Policy.RULES_V6, cutoffs);
            if (login.stopped(outcome)) continue;
            entered++;
            if (login.c().emailAccess()) takeover++;
            else if (outcome == Outcome.NOTIFIED) notified++;
        }
        System.out.printf(Locale.ROOT, "%nAfter a missed login, RULES_V6: attacks=%d logged in=%d (%s) | "
                        + "takeover (mailbox too)=%d (%s) | session only=%d, of which owner notified=%d%n",
                attacks, entered, percent(entered, attacks), takeover, percent(takeover, attacks),
                entered - takeover, notified);
    }

    /**
     * ASSUMPTIONS, not data: the synthetic logins carry no network, so each login draws one here, independently of
     * its other features (fixed seed, the same draw for every scenario).
     * Normal logins: 90% the usual place, 6% another city in the same country, 1% a country already confirmed,
     * 0.7% the person's own VPN already confirmed - none of these signal - and 2% a new country, 0.3% a new VPN,
     * which do (2.3% in all).
     * Attackers: a share connects through a residential proxy or device in the victim's city (no signal: the
     * scenario parameter, since infostealer crews buy such proxies). The rest connect remotely: 55% from another
     * country, 35% through a cloud server or VPN (both signal), 10% from another city in the victim's country
     * (no signal). Impossible travel is not simulated separately: the synthetic logins have no per-account timeline.
     * RULES_V7 = RULES_V6 plus an email step-up for any login the network signals flag.
     */
    private static void network(List<Login> logins, Cutoffs cutoffs) {
        var random = new SplittableRandom(0x6E37_5167L);
        double[] draw = logins.stream().mapToDouble(login -> random.nextDouble()).toArray();
        double normalSignal = .023, remoteSignal = .90;
        System.out.printf(Locale.ROOT, "%nNetwork signals (ASSUMED network per login: normal logins %.1f%% flagged, "
                + "remote attackers %.0f%% flagged, local-proxy attackers never)%n", 100 * normalSignal, 100 * remoteSignal);
        for (String group : List.of("All", "Trusted context mimic")) {
            System.out.println("  " + group);
            for (double local : new double[] {.1, .3, .5, .8}) {
                int attacks = 0, entered6 = 0, entered7 = 0, takeover6 = 0, takeover7 = 0;
                int normal = 0, stepUp6 = 0, stepUp7 = 0;
                for (int i = 0; i < logins.size(); i++) {
                    Login login = logins.get(i);
                    if (group.startsWith("Trusted") && !login.c().trustedMimic()) continue;
                    boolean attack = login.c().row().label() == 1;
                    boolean flagged = attack ? draw[i] >= local && (draw[i] - local) / (1 - local) < remoteSignal
                            : draw[i] < normalSignal;
                    Outcome v6 = login.outcome(Policy.RULES_V6, cutoffs);
                    Outcome v7 = flagged && (v6 == Outcome.ALLOWED || v6 == Outcome.NOTIFIED) ? Outcome.STEP_UP : v6;
                    if (attack) {
                        attacks++;
                        if (!login.stopped(v6)) {
                            entered6++;
                            if (login.c().emailAccess()) takeover6++;
                        }
                        if (!login.stopped(v7)) {
                            entered7++;
                            if (login.c().emailAccess()) takeover7++;
                        }
                    } else if (login.trusted()) {
                        normal++;
                        if (v6 == Outcome.STEP_UP) stepUp6++;
                        if (v7 == Outcome.STEP_UP) stepUp7++;
                    }
                }
                System.out.printf(Locale.ROOT, "    local-proxy attackers %2.0f%%: logged in V6=%d -> V7=%d (of %d) | "
                                + "takeover V6=%d -> V7=%d | trusted-device normal step-up V6=%s -> V7=%s%n",
                        100 * local, entered6, entered7, attacks, takeover6, takeover7,
                        percent(stepUp6, normal), percent(stepUp7, normal));
            }
        }
    }

    /**
     * ASSUMPTIONS, not data, on top of the network ones above (30% local-proxy attackers):
     * 80% of owners type their password by hand (the rest use a password manager: no rhythm signal at all); a
     * habitual typist's login has no rhythm 2% of the time (and is then flagged), otherwise it is flagged at the
     * synthetic owner rate of MlTypingRhythmEvaluation. Against a habitual typist, half the attackers send no
     * rhythm (scripts, pasting: flagged) and half type the password themselves (flagged at the synthetic
     * unfamiliar-attacker rate). All draws are independent of the other features.
     * RULES_V8 = RULES_V7 plus an email step-up for any login the typing rhythm flags.
     */
    /**
     * Measured by MlCmuKeystrokeEvaluation on the CMU keystroke benchmark (real typists), across days, split-half
     * (cutoff chosen on other subjects): owner's logins flagged 4.9%, someone who just learned the password 78.2%.
     */
    static final double[] CMU_TYPING_RATES = {.049, .782};

    private static void typing(List<Login> logins, Cutoffs cutoffs) {
        typing(logins, cutoffs, "synthetic typists",
                MlTypingRhythmEvaluation.rates(com.example.login_detection.service.TypingRhythmPolicy.CUTOFF));
        typing(logins, cutoffs, "CMU real typists", CMU_TYPING_RATES);
    }

    private static void typing(List<Login> logins, Cutoffs cutoffs, String source, double[] rates) {
        double habitual = .8, ownerMissing = .02, scripted = .5, local = .3, remoteSignal = .90, normalSignal = .023;
        var networkRandom = new SplittableRandom(0x6E37_5167L);
        double[] networkDraw = logins.stream().mapToDouble(login -> networkRandom.nextDouble()).toArray();
        var random = new SplittableRandom(0x7495_1A6EL);
        System.out.printf(Locale.ROOT, "%nTyping rhythm, rates from %s (ASSUMED: %.0f%% of owners type by hand; owner "
                        + "flag rate %.1f%%, attacker typing flag rate %.1f%%; %.0f%% of attackers send no rhythm)%n",
                source, 100 * habitual, 100 * rates[0], 100 * rates[1], 100 * scripted);
        for (String group : List.of("All", "Trusted context mimic")) {
            int attacks = 0, normal = 0;
            int[] entered = new int[3], takeover = new int[3], stepUp = new int[3];
            for (int i = 0; i < logins.size(); i++) {
                Login login = logins.get(i);
                // Draw for every login so both groups see the same assumptions.
                double victimHabit = random.nextDouble(), mode = random.nextDouble(), detect = random.nextDouble();
                if (group.startsWith("Trusted") && !login.c().trustedMimic()) continue;
                boolean attack = login.c().row().label() == 1;
                boolean networkFlag = attack
                        ? networkDraw[i] >= local && (networkDraw[i] - local) / (1 - local) < remoteSignal
                        : networkDraw[i] < normalSignal;
                boolean typingFlag = victimHabit < habitual && (attack
                        ? mode < scripted || detect < rates[1]
                        : mode < ownerMissing || detect < rates[0]);
                Outcome v6 = login.outcome(Policy.RULES_V6, cutoffs);
                boolean open = v6 == Outcome.ALLOWED || v6 == Outcome.NOTIFIED;
                Outcome[] outcomes = {v6, networkFlag && open ? Outcome.STEP_UP : v6,
                        (networkFlag || typingFlag) && open ? Outcome.STEP_UP : v6};
                if (attack) attacks++;
                else if (login.trusted()) normal++;
                for (int p = 0; p < 3; p++) {
                    if (attack && !login.stopped(outcomes[p])) {
                        entered[p]++;
                        if (login.c().emailAccess()) takeover[p]++;
                    } else if (!attack && login.trusted() && outcomes[p] == Outcome.STEP_UP) {
                        stepUp[p]++;
                    }
                }
            }
            System.out.printf(Locale.ROOT, "  %-22s logged in V6=%d V7=%d V8=%d (of %d) | takeover V6=%d V7=%d V8=%d | "
                            + "trusted-device normal step-up V6=%s V7=%s V8=%s%n",
                    group, entered[0], entered[1], entered[2], attacks, takeover[0], takeover[1], takeover[2],
                    percent(stepUp[0], normal), percent(stepUp[1], normal), percent(stepUp[2], normal));
        }
    }

    private static String percent(int numerator, int denominator) {
        return denominator == 0 ? "n/a" : String.format(Locale.ROOT, "%.2f%%", 100.0 * numerator / denominator);
    }
}
