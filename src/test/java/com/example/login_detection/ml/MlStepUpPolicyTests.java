package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.ml.LoginMlScorer.Assessment;
import com.example.login_detection.ml.LoginMlScorer.Status;
import com.example.login_detection.service.LoginFeatureService;
import com.example.login_detection.service.RuleDetectionService;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
    void mlRiskNeverBlocksOnItsOwn() {
        var features = new LoginFeaturesResponse(1L, LocalDateTime.now(), 4, 30L, 10, true, false, false, true);
        assertEquals("REQUIRE_ADDITIONAL_AUTH", rules.evaluate(features, 0, true).recommendedAction());
    }

    /** The deployed default cutoffs must keep a strong V9 score stepping up and a clean login allowed. */
    @Test
    void deployedCutoffsSeparateObviousCases() {
        var deployed = new MlStepUpPolicy(true, 0.49883243173267850, 0.50883638367131710);
        assertTrue(deployed.requiresStepUp(new Assessment(V9, Status.SCORED, .95)));
        assertFalse(deployed.requiresStepUp(new Assessment(V9, Status.SCORED, .05)));
    }
}
