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
 * at most 5% of normal logins receive an ML step-up and at most 15% a step-up or notification. A third cutoff
 * (top 30%) decides whether a single browser-characteristic mismatch on a trusted device needs a second factor. Rerun it and update these values whenever a model or its
 * training data changes. Scores from other model versions, or unscored logins, never trigger a step-up.
 */
@Component
public class MlStepUpPolicy {
    // Output of MlStepUpCalibration for the deployed V8/V9 fits; MlStepUpPolicyTests fails if they drift.
    static final String DEFAULT_V9_CUTOFF = "0.43176213125671790";
    static final String DEFAULT_V8_CUTOFF = "0.44731707302366736";
    static final String DEFAULT_V9_NOTIFY_CUTOFF = "0.26156723386399716";
    static final String DEFAULT_V8_NOTIFY_CUTOFF = "0.27397681964902293";
    static final String DEFAULT_V9_SINGLE_MISMATCH_CUTOFF = "0.16102893636700627";
    static final String DEFAULT_V8_SINGLE_MISMATCH_CUTOFF = "0.17222943447979516";

    private final boolean enabled;
    private final Map<String, Double> cutoffs;
    private final Map<String, Double> notifyCutoffs;
    private final Map<String, Double> singleMismatchCutoffs;

    public MlStepUpPolicy(boolean enabled, double v9Cutoff, double v8Cutoff) {
        this(enabled, v9Cutoff, v8Cutoff, Double.POSITIVE_INFINITY, Double.POSITIVE_INFINITY);
    }

    public MlStepUpPolicy(boolean enabled, double v9Cutoff, double v8Cutoff, double v9NotifyCutoff,
                          double v8NotifyCutoff) {
        this(enabled, v9Cutoff, v8Cutoff, v9NotifyCutoff, v8NotifyCutoff, 0, 0);
    }

    @Autowired
    public MlStepUpPolicy(
            @Value("${login.ml.step-up.enabled:true}") boolean enabled,
            @Value("${login.ml.step-up.cutoff.v9:" + DEFAULT_V9_CUTOFF + "}") double v9Cutoff,
            @Value("${login.ml.step-up.cutoff.v8:" + DEFAULT_V8_CUTOFF + "}") double v8Cutoff,
            @Value("${login.ml.notify.cutoff.v9:" + DEFAULT_V9_NOTIFY_CUTOFF + "}") double v9NotifyCutoff,
            @Value("${login.ml.notify.cutoff.v8:" + DEFAULT_V8_NOTIFY_CUTOFF + "}") double v8NotifyCutoff,
            @Value("${login.ml.single-mismatch.cutoff.v9:" + DEFAULT_V9_SINGLE_MISMATCH_CUTOFF + "}")
            double v9SingleMismatchCutoff,
            @Value("${login.ml.single-mismatch.cutoff.v8:" + DEFAULT_V8_SINGLE_MISMATCH_CUTOFF + "}")
            double v8SingleMismatchCutoff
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
        this.singleMismatchCutoffs = Map.of(
                LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, v9SingleMismatchCutoff,
                LoginMlScorer.OTP_FAILURE_MODEL_VERSION, v8SingleMismatchCutoff
        );
    }

    /**
     * Whether a single browser-characteristic mismatch on a trusted device still needs a second factor: yes unless
     * a calibrated behaviour score is below the single-mismatch cutoff. Without a score there is no evidence the
     * login is ordinary, so it does. Returns null when the policy is disabled: every mismatch then steps up.
     */
    public Boolean confirmsSingleMismatch(LoginMlScorer.Assessment assessment) {
        if (!enabled) {
            return null;
        }
        if (assessment == null || assessment.status() != LoginMlScorer.Status.SCORED || assessment.score() == null
                || !singleMismatchCutoffs.containsKey(assessment.modelVersion())) {
            return true;
        }
        return atOrAbove(assessment, singleMismatchCutoffs);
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
