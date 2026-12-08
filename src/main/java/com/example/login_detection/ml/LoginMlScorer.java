package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.List;
import java.util.function.Function;
import java.util.function.ToDoubleFunction;

@Component
public class LoginMlScorer {
    private static final Logger log = LoggerFactory.getLogger(LoginMlScorer.class);
    private static final String TRAINING_DATA = "synthetic-v2";
    private static final String BASE_MODEL_VERSION = "iforest-v2-" + TRAINING_DATA;
    private static final String DEVICE_MODEL_VERSION = "iforest-v3-trusted-device";
    private static final String BEHAVIOR_MODEL_VERSION = "iforest-v4-account-behavior";
    private static final String LABELED_MODEL_VERSION = "logistic-v5-account-behavior";
    private static final String CROSS_ACCOUNT_MODEL_VERSION = "logistic-v7-cross-account";
    static final String OTP_FAILURE_MODEL_VERSION = "logistic-v8-email-failures";
    static final String TRUSTED_DEVICE_AGE_MODEL_VERSION = "logistic-v9-trusted-device-age";
    static final String RBA_MODEL_VERSION = "logistic-v10-rba";
    static final String RBA_TRAINING_DATA = "ml/rba-v1/train.csv";

    public enum Status {
        SCORED, INSUFFICIENT_DATA, MODEL_UNAVAILABLE, SCORING_ERROR
    }

    public record Assessment(String modelVersion, Status status, Double score) {}

    private final IsolationForestModel baseModel;
    private final IsolationForestModel deviceModel;
    private final IsolationForestModel behaviorModel;
    private final LabeledLoginRiskModel labeledBehaviorModel;
    private final LabeledLoginRiskModel crossAccountModel;
    private final LabeledLoginRiskModel otpFailureModel;
    private final LabeledLoginRiskModel trustedDeviceAgeModel;
    private final RbaLoginRiskModel rbaModel;

    public LoginMlScorer() {
        var rows = loadTrainingRows("ml/" + TRAINING_DATA + "/train.csv");
        baseModel = fit(rows, BASE_MODEL_VERSION, MlTrainingEvaluation::fitTrainingRows);
        deviceModel = fit(rows, DEVICE_MODEL_VERSION, TrustedDeviceFeatureModel::fit);
        var labeledRows = loadTrainingRows("ml/synthetic-v5/labeled-fit.csv");
        labeledBehaviorModel = fit(labeledRows, LABELED_MODEL_VERSION, MlLabeledLoginComparison::fit);
        crossAccountModel = fit(labeledRows, CROSS_ACCOUNT_MODEL_VERSION, MlCrossAccountFailureComparison::fit);
        otpFailureModel = fit(labeledRows, OTP_FAILURE_MODEL_VERSION, MlOtpFailureComparison::fit);
        trustedDeviceAgeModel = fit(labeledRows, TRUSTED_DEVICE_AGE_MODEL_VERSION, MlTrustedDeviceAgeComparison::fit);
        rbaModel = loadRbaModel();
        behaviorModel = labeledBehaviorModel == null
                ? fit(rows, BEHAVIOR_MODEL_VERSION, AccountBehaviorModel::fit)
                : null;
    }

    private List<MlTrainingEvaluation.Row> loadTrainingRows(String resource) {
        var trainingFile = new ClassPathResource(resource);
        try (var input = trainingFile.getInputStream()) {
            return MlTrainingEvaluation.parse(input.readAllBytes(), "train", TRAINING_DATA);
        } catch (IOException | RuntimeException exception) {
            log.error("ML 학습 데이터 초기화 실패. resource={}", resource, exception);
            return List.of();
        }
    }

    public boolean isRbaModel(Assessment assessment) {
        return assessment != null && RBA_MODEL_VERSION.equals(assessment.modelVersion());
    }

    private RbaLoginRiskModel loadRbaModel() {
        try (var input = new ClassPathResource(RBA_TRAINING_DATA).getInputStream()) {
            return RbaLoginRiskModel.fitCsv(input);
        } catch (IOException | RuntimeException exception) {
            log.error("ML 모델 초기화 실패. modelVersion={}", RBA_MODEL_VERSION, exception);
            return null;
        }
    }

    private <M> M fit(
            List<MlTrainingEvaluation.Row> rows, String version,
            Function<List<MlTrainingEvaluation.Row>, M> trainer
    ) {
        if (rows.isEmpty()) return null;
        try {
            return trainer.apply(rows);
        } catch (RuntimeException exception) {
            log.error("ML 모델 초기화 실패. modelVersion={}", version, exception);
            return null;
        }
    }

    public Assessment assess(LoginFeaturesResponse features) {
        Boolean trusted = features.trustedDevice();
        if (trusted != null && deviceModel != null) {
            return score(features, deviceModel::score, DEVICE_MODEL_VERSION,
                    vector -> TrustedDeviceFeatureModel.vector(vector, trusted));
        }
        return score(features, baseModel == null ? null : baseModel::score,
                BASE_MODEL_VERSION, Function.identity());
    }

    public Assessment assessBehavior(
            LoginFeaturesResponse features, Long otherAccountsFailedSameIp, Long otpFailures
    ) {
        return assessBehavior(features, otherAccountsFailedSameIp, otpFailures, null, null);
    }

    /**
     * newCountry is the network check's verdict (null when the network was not checked). With it and the
     * other-account count, the login is scored by V10, trained on the public RBA data set; without them, by the
     * synthetic-trained V5 to V9 chain below.
     */
    public Assessment assessBehavior(
            LoginFeaturesResponse features, Long otherAccountsFailedSameIp, Long otpFailures,
            Long enrollmentAgeSeconds, Long lastMfaAgeSeconds, Boolean newCountry
    ) {
        if (rbaModel == null || otherAccountsFailedSameIp == null || newCountry == null) {
            return assessBehavior(features, otherAccountsFailedSameIp, otpFailures, enrollmentAgeSeconds,
                    lastMfaAgeSeconds);
        }
        try {
            return RbaLoginRiskModel.vector(features, otherAccountsFailedSameIp, newCountry)
                    .map(row -> new Assessment(RBA_MODEL_VERSION, Status.SCORED, rbaModel.score(row)))
                    .orElseGet(() -> new Assessment(RBA_MODEL_VERSION, Status.INSUFFICIENT_DATA, null));
        } catch (RuntimeException exception) {
            log.error("ML 점수 계산 실패. attemptId={}, modelVersion={}, 예외 유형={}",
                    features.attemptId(), RBA_MODEL_VERSION, exception.getClass().getSimpleName());
            return new Assessment(RBA_MODEL_VERSION, Status.SCORING_ERROR, null);
        }
    }

    public Assessment assessBehavior(
            LoginFeaturesResponse features, Long otherAccountsFailedSameIp, Long otpFailures,
            Long enrollmentAgeSeconds, Long lastMfaAgeSeconds
    ) {
        var behavior = features.behavior();
        Boolean trusted = features.trustedDevice();
        boolean hasOtpFeatures = otherAccountsFailedSameIp != null && otpFailures != null;
        boolean useOtpModel = otpFailureModel != null && hasOtpFeatures;
        boolean useAgeModel = trustedDeviceAgeModel != null && Boolean.TRUE.equals(trusted) && hasOtpFeatures
                && enrollmentAgeSeconds != null && lastMfaAgeSeconds != null
                && lastMfaAgeSeconds >= 0 && lastMfaAgeSeconds <= enrollmentAgeSeconds;
        boolean useCrossAccountModel = crossAccountModel != null && otherAccountsFailedSameIp != null;
        String version = BEHAVIOR_MODEL_VERSION;
        if (useAgeModel) {
            version = TRUSTED_DEVICE_AGE_MODEL_VERSION;
        } else if (useOtpModel) {
            version = OTP_FAILURE_MODEL_VERSION;
        } else if (useCrossAccountModel) {
            version = CROSS_ACCOUNT_MODEL_VERSION;
        } else if (labeledBehaviorModel != null) {
            version = LABELED_MODEL_VERSION;
        }
        if (trusted == null || behavior == null || !behavior.isAvailable()) {
            return new Assessment(version, Status.INSUFFICIENT_DATA, null);
        }
        Function<double[], double[]> behaviorVector = vector ->
                AccountBehaviorModel.vector(vector, trusted, behavior.hourFrequency(), behavior.deviceFrequency());
        if (useAgeModel || useOtpModel || useCrossAccountModel) {
            Function<double[], double[]> crossAccountVector = vector ->
                    MlCrossAccountFailureComparison.vector(behaviorVector.apply(vector), otherAccountsFailedSameIp);
            if (useAgeModel || useOtpModel) {
                Function<double[], double[]> otpVector =
                        vector -> MlOtpFailureComparison.vector(crossAccountVector.apply(vector), otpFailures);
                if (useAgeModel) {
                    return score(features, trustedDeviceAgeModel::score, version, vector ->
                            MlTrustedDeviceAgeComparison.vector(otpVector.apply(vector),
                                    enrollmentAgeSeconds, lastMfaAgeSeconds));
                }
                return score(features, otpFailureModel::score, version, otpVector);
            }
            return score(features, crossAccountModel::score, version, crossAccountVector);
        }
        ToDoubleFunction<double[]> model = labeledBehaviorModel != null
                ? labeledBehaviorModel::score
                : behaviorModel == null ? null : behaviorModel::score;
        return score(features, model, version, behaviorVector);
    }

    private Assessment score(
            LoginFeaturesResponse features, ToDoubleFunction<double[]> model, String version,
            Function<double[], double[]> addFeatures
    ) {
        if (model == null) {
            return new Assessment(version, Status.MODEL_UNAVAILABLE, null);
        }

        try {
            var vector = LoginFeatureVector.from(features);
            if (vector.isEmpty()) {
                return new Assessment(version, Status.INSUFFICIENT_DATA, null);
            }
            return new Assessment(version, Status.SCORED, model.applyAsDouble(addFeatures.apply(vector.get())));
        } catch (RuntimeException exception) {
            log.error("ML 점수 계산 실패. attemptId={}, modelVersion={}, 예외 유형={}",
                    features.attemptId(), version, exception.getClass().getSimpleName());
            return new Assessment(version, Status.SCORING_ERROR, null);
        }
    }
}
