package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.ml.LoginMlScorer.Assessment;
import com.example.login_detection.ml.LoginMlScorer.Status;
import com.example.login_detection.service.LoginFeatureService;
import com.example.login_detection.service.RuleDetectionService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class MlStepUpPolicyTests {
    private static final String V9 = LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION;
    private static final String V8 = LoginMlScorer.OTP_FAILURE_MODEL_VERSION;

    private final MlStepUpPolicy policy = new MlStepUpPolicy(true, .5, .6);
    private final RuleDetectionService rules = new RuleDetectionService(mock(LoginFeatureService.class));

    @Test
    void stepsUpAtOrAboveTheCutoffOfTheScoringModel() {
        assertTrue(policy.requiresStepUp(new Assessment(V9, Status.SCORED, .5)));
        assertFalse(policy.requiresStepUp(new Assessment(V9, Status.SCORED, .49)));
        assertFalse(policy.requiresStepUp(new Assessment(V8, Status.SCORED, .55)));
        assertTrue(policy.requiresStepUp(new Assessment(V8, Status.SCORED, .6)));
    }

    @Test
    void uncalibratedOrUnscoredAssessmentsNeverStepUp() {
        assertFalse(policy.requiresStepUp(new Assessment("logistic-v7-cross-account", Status.SCORED, .99)));
        assertFalse(policy.requiresStepUp(new Assessment(V9, Status.INSUFFICIENT_DATA, null)));
        assertFalse(policy.requiresStepUp(new Assessment(V9, Status.SCORING_ERROR, null)));
        assertFalse(policy.requiresStepUp(null));
    }

    @Test
    void disabledPolicyIsNotConsulted() {
        assertNull(new MlStepUpPolicy(false, .5, .6).requiresStepUp(new Assessment(V9, Status.SCORED, .99)));
        assertFalse(new MlStepUpPolicy(false, .5, .6, .2, .3).notifiesOwner(new Assessment(V9, Status.SCORED, .99)));
    }

    @Test
    void notificationBandSitsBelowTheStepUpCutoff() {
        var banded = new MlStepUpPolicy(true, .5, .6, .2, .3);
        assertTrue(banded.notifiesOwner(new Assessment(V9, Status.SCORED, .2)));
        assertFalse(banded.requiresStepUp(new Assessment(V9, Status.SCORED, .2)));
        assertFalse(banded.notifiesOwner(new Assessment(V9, Status.SCORED, .19)));
        assertFalse(banded.notifiesOwner(new Assessment(V8, Status.SCORED, .29)));
        assertFalse(banded.notifiesOwner(new Assessment(V9, Status.INSUFFICIENT_DATA, null)));
        assertFalse(policy.notifiesOwner(new Assessment(V9, Status.SCORED, .99)), "no notify cutoffs configured");
    }

    @Test
    void mlRiskTurnsAllowIntoStepUpWithoutChangingTheRuleScore() {
        var features = new LoginFeaturesResponse(1L, LocalDateTime.now(), 0, 86_400L, 10, true, false, false, true);
        var allowed = rules.evaluate(features, 0, false);
        assertEquals("ALLOW", allowed.recommendedAction());
        assertEquals("rules-v4", allowed.ruleVersion());

        var risky = rules.evaluate(features, 0, true);
        assertEquals("REQUIRE_ADDITIONAL_AUTH", risky.recommendedAction());
        assertEquals(allowed.riskScore(), risky.riskScore());
        assertTrue(risky.reasons().stream().anyMatch(reason -> reason.contains("ML")));
    }

    @Test
    void singleMismatchNeedsAStepUpOnlyWhenTheScoreIsHighOrMissing() {
        var gated = new MlStepUpPolicy(true, .5, .6, .2, .3, .1, .15);
        assertFalse(gated.confirmsSingleMismatch(new Assessment(V9, Status.SCORED, .09)));
        assertTrue(gated.confirmsSingleMismatch(new Assessment(V9, Status.SCORED, .1)));
        assertFalse(gated.confirmsSingleMismatch(new Assessment(V8, Status.SCORED, .14)));
        assertTrue(gated.confirmsSingleMismatch(new Assessment(V9, Status.INSUFFICIENT_DATA, null)), "no evidence");
        assertTrue(gated.confirmsSingleMismatch(new Assessment("logistic-v7-cross-account", Status.SCORED, .0)));
        assertNull(new MlStepUpPolicy(false, .5, .6, .2, .3, .1, .15).confirmsSingleMismatch(null));

        var trusted = new LoginFeaturesResponse(1L, LocalDateTime.now(), 0, 86_400L, 10, true, false, false, true);
        var ordinary = rules.evaluate(trusted, 1, false, 0L, false);
        assertEquals("ALLOW", ordinary.recommendedAction());
        assertEquals("rules-v6", ordinary.ruleVersion());
        assertEquals("REQUIRE_ADDITIONAL_AUTH", rules.evaluate(trusted, 1, false, 0L, true).recommendedAction());
        assertEquals("REQUIRE_ADDITIONAL_AUTH", rules.evaluate(trusted, 2, false, 0L, false).recommendedAction(),
                "two differences always step up");
        assertEquals("REQUIRE_ADDITIONAL_AUTH", rules.evaluate(trusted, 1, false, 0L, null).recommendedAction(),
                "without the ML verdict every mismatch steps up");
    }

    @Test
    void mlRiskNeverBlocksOnItsOwn() {
        var features = new LoginFeaturesResponse(1L, LocalDateTime.now(), 4, 30L, 10, true, false, false, true);
        assertEquals("REQUIRE_ADDITIONAL_AUTH", rules.evaluate(features, 0, true).recommendedAction());
    }

    /** The deployed default cutoffs must keep a strong V9 score stepping up and a clean login allowed. */
    @Test
    void deployedCutoffsSeparateObviousCases() {
        var deployed = new MlStepUpPolicy(true, Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_NOTIFY_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_NOTIFY_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_SINGLE_MISMATCH_CUTOFF),
                Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_SINGLE_MISMATCH_CUTOFF));
        assertTrue(deployed.requiresStepUp(new Assessment(V9, Status.SCORED, .95)));
        assertFalse(deployed.requiresStepUp(new Assessment(V9, Status.SCORED, .05)));
    }

    /**
     * Fails when a model, its training data or the synthetic generator changes without updating the cutoffs.
     * Fix: run MlStepUpCalibration and copy its printed cutoffs into MlStepUpPolicy.
     */
    @Test
    void defaultCutoffsMatchCalibrationOfTheDeployedModels(@TempDir Path data) throws IOException {
        byte[] labeled;
        try (var input = getClass().getClassLoader().getResourceAsStream("ml/synthetic-v5/labeled-fit.csv")) {
            assertNotNull(input, "labeled-fit.csv must be on the classpath");
            labeled = input.readAllBytes();
        }
        var cutoffs = MlStepUpCalibration.calibrate(MlTrainingEvaluation.parse(labeled, "train", "synthetic-v2"), data);
        String rerun = "Model or data changed: rerun MlStepUpCalibration and update MlStepUpPolicy defaults";
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_CUTOFF), cutoffs.v9(), 0, rerun);
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_CUTOFF), cutoffs.v8(), 0, rerun);
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_NOTIFY_CUTOFF), cutoffs.notifyV9(), 0, rerun);
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_NOTIFY_CUTOFF), cutoffs.notifyV8(), 0, rerun);
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V9_SINGLE_MISMATCH_CUTOFF), cutoffs.mismatchV9(), 0, rerun);
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V8_SINGLE_MISMATCH_CUTOFF), cutoffs.mismatchV8(), 0, rerun);
    }
}
