package com.example.login_detection.service;

import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.entity.DetectionResult;
import com.example.login_detection.ml.LoginMlScorer;
import com.example.login_detection.ml.MlStepUpPolicy;
import com.example.login_detection.repository.DetectionResultRepository;
import com.example.login_detection.service.LoginFeatureService.DetectionFeatures;
import org.springframework.stereotype.Service;

import java.util.Map;

@Service
public class DetectionResultService {

    private final LoginFeatureService loginFeatureService;
    private final RuleDetectionService ruleDetectionService;
    private final LoginMlScorer loginMlScorer;
    private final DetectionResultRepository detectionResultRepository;
    private final LoginEmailFailureHistory loginEmailFailureHistory;
    private final MlStepUpPolicy mlStepUpPolicy;
    private final NetworkSignalService networkSignals;
    private final TypingRhythmPolicy typingRhythm;
    private final YoungAccountPolicy youngAccount;

    public DetectionResultService(
            LoginFeatureService loginFeatureService,
            RuleDetectionService ruleDetectionService,
            LoginMlScorer loginMlScorer,
            DetectionResultRepository detectionResultRepository,
            LoginEmailFailureHistory loginEmailFailureHistory,
            MlStepUpPolicy mlStepUpPolicy,
            NetworkSignalService networkSignals,
            TypingRhythmPolicy typingRhythm,
            YoungAccountPolicy youngAccount
    ) {
        this.typingRhythm = typingRhythm;
        this.youngAccount = youngAccount;
        this.networkSignals = networkSignals;
        this.loginFeatureService = loginFeatureService;
        this.ruleDetectionService = ruleDetectionService;
        this.loginMlScorer = loginMlScorer;
        this.detectionResultRepository = detectionResultRepository;
        this.loginEmailFailureHistory = loginEmailFailureHistory;
        this.mlStepUpPolicy = mlStepUpPolicy;
    }

    // 기존 수동 저장 API에서 사용
    public Map<String, Object> analyzeAndSaveLatest(String email) {
        return saveResult(email, loginFeatureService.getLatestDetectionFeatures(email));
    }

    // 로그인 직후 해당 기록 ID로 자동 분석
    public Map<String, Object> analyzeAndSave(
            String email,
            Long attemptId
    ) {
        return saveResult(email, loginFeatureService.getDetectionFeatures(email, attemptId));
    }

    private Map<String, Object> saveResult(
            String email,
            DetectionFeatures detection
    ) {
        var features = detection.features();
        Long otherAccounts = detection.otherAccountsFailedSameIp();
        Long otpFailures = otherAccounts == null ? null
                : loginEmailFailureHistory.countBefore(email, features.attemptedAt());
        Long enrollmentAge = detection.trustedDeviceAgeSeconds();
        Long lastMfaAge = detection.trustedDeviceLastMfaAgeSeconds();
        LoginMlScorer.Assessment ml = loginMlScorer.assess(features);
        NetworkSignalService.Assessment network =
                features.attemptId() == null ? null : networkSignals.assess(email, features.attemptId());
        LoginMlScorer.Assessment behaviorMl = loginMlScorer.assessBehavior(features, otherAccounts, otpFailures,
                enrollmentAge, lastMfaAge, network == null ? null : network.newCountry());
        // Browser fingerprints are not in V10's training data, so it may only waive a single mismatch with the
        // same history the synthetic models needed (5 confirmed logins in 30 days); otherwise the mismatch steps up.
        boolean behaviorKnown = features.behavior() != null && features.behavior().isAvailable();
        LoginMlScorer.Assessment mismatchMl = behaviorKnown || !loginMlScorer.isRbaModel(behaviorMl) ? behaviorMl : null;
        RuleDetectionResponse result = ruleDetectionService.evaluate(
                features, detection.deviceFingerprintMismatches(), mlStepUpPolicy.requiresStepUp(behaviorMl),
                detection.unexplainedFailures(), mlStepUpPolicy.confirmsSingleMismatch(mismatchMl), network,
                features.attemptId() == null ? null : typingRhythm.assess(email, features.attemptId()),
                youngAccount.newIpOnYoungAccount(features));
        if ("ALLOW".equals(result.recommendedAction()) && mlStepUpPolicy.notifiesOwner(behaviorMl)) {
            result = result.withOwnerNotification();
        }

        DetectionResult saved =
                detectionResultRepository.saveAndFlush(
                        new DetectionResult(email, result, ml, behaviorMl, otherAccounts, otpFailures,
                                enrollmentAge, lastMfaAge)
                );

        return Map.of(
                "detectionId", saved.getId(),
                "analyzedAt", saved.getAnalyzedAt(),
                "message", "탐지 결과가 저장되었습니다.",
                "result", result
        );
    }
}
