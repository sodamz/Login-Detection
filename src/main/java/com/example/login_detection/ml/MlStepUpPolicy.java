package com.example.login_detection.ml;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Decides whether a behaviour-model score is high enough to ask for an email code.
 * The score never blocks a login or raises the rule risk score on its own.
 *
 * Default cutoffs come from {@link MlStepUpCalibration}: on synthetic trusted-device logins the rules would allow,
 * at most 3.5% of normal logins receive an ML step-up. Rerun it and update these values whenever a model or its
 * training data changes. Scores from other model versions, or unscored logins, never trigger a step-up.
 */
@Component
public class MlStepUpPolicy {
    // Output of MlStepUpCalibration for the deployed V8/V9 fits; MlStepUpPolicyTests fails if they drift.
    static final String DEFAULT_V9_CUTOFF = "0.49883243173267850";
    static final String DEFAULT_V8_CUTOFF = "0.50883638367131710";

    private final boolean enabled;
    private final Map<String, Double> cutoffs;

    public MlStepUpPolicy(
            @Value("${login.ml.step-up.enabled:true}") boolean enabled,
            @Value("${login.ml.step-up.cutoff.v9:" + DEFAULT_V9_CUTOFF + "}") double v9Cutoff,
            @Value("${login.ml.step-up.cutoff.v8:" + DEFAULT_V8_CUTOFF + "}") double v8Cutoff
    ) {
        this.enabled = enabled;
        this.cutoffs = Map.of(
                LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, v9Cutoff,
                LoginMlScorer.OTP_FAILURE_MODEL_VERSION, v8Cutoff
        );
    }

    /** Returns null when the policy is disabled, so callers can record that ML was not consulted. */
    public Boolean requiresStepUp(LoginMlScorer.Assessment assessment) {
        if (!enabled) {
            return null;
        }
        if (assessment == null || assessment.status() != LoginMlScorer.Status.SCORED || assessment.score() == null) {
            return false;
        }
        Double cutoff = cutoffs.get(assessment.modelVersion());
        return cutoff != null && assessment.score() >= cutoff;
    }
}
