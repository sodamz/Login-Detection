package com.example.login_detection.ml;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Decides whether a behaviour-model score is high enough to ask for a second factor, or, one band lower, to send
 * the account owner a new-login notification. The score never blocks a login or raises the rule risk score.
 *
 * V10, trained on the public RBA data set and used whenever the network was checked, takes its cutoffs from
 * {@link MlRbaEvaluation} with the same budgets on that data set's normal logins. V8/V9 cutoffs come from
 * {@link MlStepUpCalibration}: on synthetic trusted-device logins the rules would allow,
 * at most 5% of normal logins receive an ML step-up and at most 15% a step-up or notification. A third cutoff
 * (top 30%) decides whether a single browser-characteristic mismatch on a trusted device needs a second factor. Rerun it and update these values whenever a model or its
 * training data changes. Scores from other model versions, or unscored logins, never trigger a step-up.
 */
@Component
public class MlStepUpPolicy {
    // Output of MlStepUpCalibration for the deployed V8/V9 fits; MlStepUpPolicyTests fails if they drift.
    // Output of MlRbaEvaluation for the shipped V10 fit (ml/rba-v1/train.csv), same budgets on the RBA data set's
    // normal logins the rules and network would allow.
    static final String DEFAULT_V10_CUTOFF = "0.0030731785854244084";
    static final String DEFAULT_V10_NOTIFY_CUTOFF = "0.0027673010873659620";
    static final String DEFAULT_V10_SINGLE_MISMATCH_CUTOFF = "0.0027256443201506453";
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

    public MlStepUpPolicy(boolean enabled, double v9Cutoff, double v8Cutoff, double v9NotifyCutoff,
                          double v8NotifyCutoff, double v9SingleMismatchCutoff, double v8SingleMismatchCutoff) {
        this(enabled, v9Cutoff, v8Cutoff, v9NotifyCutoff, v8NotifyCutoff, v9SingleMismatchCutoff,
                v8SingleMismatchCutoff, Double.parseDouble(DEFAULT_V10_CUTOFF),
                Double.parseDouble(DEFAULT_V10_NOTIFY_CUTOFF), Double.parseDouble(DEFAULT_V10_SINGLE_MISMATCH_CUTOFF));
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
            double v8SingleMismatchCutoff,
            @Value("${login.ml.step-up.cutoff.v10:" + DEFAULT_V10_CUTOFF + "}") double v10Cutoff,
            @Value("${login.ml.notify.cutoff.v10:" + DEFAULT_V10_NOTIFY_CUTOFF + "}") double v10NotifyCutoff,
            @Value("${login.ml.single-mismatch.cutoff.v10:" + DEFAULT_V10_SINGLE_MISMATCH_CUTOFF + "}")
            double v10SingleMismatchCutoff
    ) {
        this.enabled = enabled;
        this.cutoffs = Map.of(
                LoginMlScorer.RBA_MODEL_VERSION, v10Cutoff,
                LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, v9Cutoff,
                LoginMlScorer.OTP_FAILURE_MODEL_VERSION, v8Cutoff
        );
        this.notifyCutoffs = Map.of(
                LoginMlScorer.RBA_MODEL_VERSION, v10NotifyCutoff,
                LoginMlScorer.TRUSTED_DEVICE_AGE_MODEL_VERSION, v9NotifyCutoff,
                LoginMlScorer.OTP_FAILURE_MODEL_VERSION, v8NotifyCutoff
        );
        this.singleMismatchCutoffs = Map.of(
                LoginMlScorer.RBA_MODEL_VERSION, v10SingleMismatchCutoff,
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

    /**
     * The score at or above which a model's login gets an ML step-up, or null when the policy is disabled or the
     * model has no cutoff. Model scores are probabilities on very different scales (V10's cutoff is about 0.003),
     * so screens show a score as a multiple of this cutoff rather than as a raw number.
     */
    public Double stepUpCutoff(String modelVersion) {
        return enabled && modelVersion != null ? cutoffs.get(modelVersion) : null;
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
