package com.example.login_detection.ml;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** The cutoff the admin dashboard divides ML scores by is the one the login decision uses. */
class MlStepUpCutoffTests {

    @Test
    void theStepUpCutoffIsExposedPerModel() {
        var policy = new MlStepUpPolicy(true, 0.4, 0.45);
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V10_CUTOFF),
                policy.stepUpCutoff(LoginMlScorer.RBA_MODEL_VERSION));
        assertEquals(0.4, policy.stepUpCutoff(LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION));
        assertNull(policy.stepUpCutoff("unknown-model"));
        assertNull(policy.stepUpCutoff(null));
    }

    @Test
    void withMlStepUpOffThereIsNoCutoff() {
        assertNull(new MlStepUpPolicy(false, 0.4, 0.45).stepUpCutoff(LoginMlScorer.RBA_MODEL_VERSION));
    }

    @Test
    void aScoreAtTheCutoffStepsUp() {
        var policy = new MlStepUpPolicy(true, 0.4, 0.45);
        double cutoff = policy.stepUpCutoff(LoginMlScorer.RBA_MODEL_VERSION);
        var atCutoff = new LoginMlScorer.Assessment(LoginMlScorer.RBA_MODEL_VERSION, LoginMlScorer.Status.SCORED, cutoff);
        var below = new LoginMlScorer.Assessment(LoginMlScorer.RBA_MODEL_VERSION, LoginMlScorer.Status.SCORED, cutoff * 0.99);
        assertEquals(Boolean.TRUE, policy.requiresStepUp(atCutoff), "ratio 1 is shown as over the cutoff");
        assertEquals(Boolean.FALSE, policy.requiresStepUp(below));
    }
}
