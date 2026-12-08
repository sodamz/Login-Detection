package com.example.login_detection.ml;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Decides whether a behaviour-model score is high enough to ask for a second factor, or, one band lower, to send
 * the account owner a new-login notification. The score never blocks a login or raises the rule risk score.
 *
 * Default cutoffs come from {@link MlStepUpCalibration}: on synthetic trusted-device logins the rules would allow,
 * at most 5% of normal logins receive an ML step-up and at most 15% a step-up or notification. Rerun it and update these values whenever a model or its
 * training data changes. Scores from other model versions, or unscored logins, never trigger a step-up.
 */
@Component
public class MlStepUpPolicy {
    // Output of MlStepUpCalibration for the deployed V8/V9 fits; MlStepUpPolicyTests fails if they drift.
    static final String DEFAULT_V9_CUTOFF = "0.43176213125671790";
    static final String DEFAULT_V8_CUTOFF = "0.44731707302366736";
    static final String DEFAULT_V9_NOTIFY_CUTOFF = "0.26156723386399716";
    static final String DEFAULT_V8_NOTIFY_CUTOFF = "0.27397681964902293";

    private final boolean enabled;
    private final Map<String, Double> cutoffs;
    private final Map<String, Double> notifyCutoffs;

    public MlStepUpPolicy(boolean enabled, double v9Cutoff, double v8Cutoff) {
        this(enabled, v9Cutoff, v8Cutoff, Double.POSITIVE_INFINITY, Double.POSITIVE_INFINITY);
    }

    @Autowired
    public MlStepUpPolicy(
            @Value("${login.ml.step-up.enabled:true}") boolean enabled,
            @Value("${login.ml.step-up.cutoff.v9:" + DEFAULT_V9_CUTOFF + "}") double v9Cutoff,
            @Value("${login.ml.step-up.cutoff.v8:" + DEFAULT_V8_CUTOFF + "}") double v8Cutoff,
            @Value("${login.ml.notify.cutoff.v9:" + DEFAULT_V9_NOTIFY_CUTOFF + "}") double v9NotifyCutoff,
            @Value("${login.ml.notify.cutoff.v8:" + DEFAULT_V8_NOTIFY_CUTOFF + "}") double v8NotifyCutoff
    ) {
        this.enabled = enabled;
        this.cutoffs = Map.of(
                LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, v9Cutoff,
                LoginMlScorer.OTP_FAILURE_MODEL_VERSION, v8Cutoff
        );
        this.notifyCutoffs = Map.of(
                LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, v9NotifyCutoff,
                LoginMlScorer.OTP_FAILURE_MODEL_VERSION, v8NotifyCutoff
        );
    }

    /** Returns null when the policy is disabled, so callers can record that ML was not consulted. */
    public Boolean requiresStepUp(LoginMlScorer.Assessment assessment) {
        if (!enabled) {
            return null;
        }
        return atOrAbove(assessment, cutoffs);
    }

    /**
     * True when a login the rules allow should still be reported to the account owner by email. Logins that
     * already receive a step-up are notified too; callers only act on it for allowed logins.
     */
    public boolean notifiesOwner(LoginMlScorer.Assessment assessment) {
        return enabled && atOrAbove(assessment, notifyCutoffs);
    }

    private static boolean atOrAbove(LoginMlScorer.Assessment assessment, Map<String, Double> cutoffs) {
        if (assessment == null || assessment.status() != LoginMlScorer.Status.SCORED || assessment.score() == null) {
            return false;
        }
        Double cutoff = cutoffs.get(assessment.modelVersion());
        return cutoff != null && assessment.score() >= cutoff;
    }
}
