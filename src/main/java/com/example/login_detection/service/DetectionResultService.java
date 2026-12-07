package com.example.login_detection.service;

import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.entity.DetectionResult;
import com.example.login_detection.ml.LoginMlScorer;
import com.example.login_detection.repository.DetectionResultRepository;
import com.example.login_detection.service.LoginFeatureService.DetectionFeatures;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;

@Service
public class DetectionResultService {

    private final LoginFeatureService loginFeatureService;
    private final RuleDetectionService ruleDetectionService;
    private final LoginMlScorer loginMlScorer;
    private final DetectionResultRepository detectionResultRepository;

    public DetectionResultService(
            LoginFeatureService loginFeatureService,
            RuleDetectionService ruleDetectionService,
            LoginMlScorer loginMlScorer,
            DetectionResultRepository detectionResultRepository
    ) {
        this.loginFeatureService = loginFeatureService;
        this.ruleDetectionService = ruleDetectionService;
        this.loginMlScorer = loginMlScorer;
        this.detectionResultRepository = detectionResultRepository;
    }

    // 기존 수동 저장 API에서 사용
    @Transactional
    public Map<String, Object> analyzeAndSaveLatest(String email) {
        return saveResult(email, loginFeatureService.getLatestDetectionFeatures(email));
    }

    // 로그인 직후 해당 기록 ID로 자동 분석
    @Transactional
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
        RuleDetectionResponse result =
                ruleDetectionService.evaluate(features);

        LoginMlScorer.Assessment ml = loginMlScorer.assess(features);
        LoginMlScorer.Assessment behaviorMl =
                loginMlScorer.assessBehavior(features, detection.otherAccountsFailedSameIp());

        DetectionResult saved =
                detectionResultRepository.saveAndFlush(
                        new DetectionResult(email, result, ml, behaviorMl, detection.otherAccountsFailedSameIp())
                );

        return Map.of(
                "detectionId", saved.getId(),
                "analyzedAt", saved.getAnalyzedAt(),
                "message", "탐지 결과가 저장되었습니다.",
                "result", result
        );
    }
}