package com.example.login_detection.service;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.entity.DetectionResult;
import com.example.login_detection.ml.LoginMlScorer;
import com.example.login_detection.repository.DetectionResultRepository;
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
        LoginFeaturesResponse features =
                loginFeatureService.getLatestFeatures(email);

        return saveResult(email, features);
    }

    // 로그인 직후 해당 기록 ID로 자동 분석
    @Transactional
    public Map<String, Object> analyzeAndSave(
            String email,
            Long attemptId
    ) {
        LoginFeaturesResponse features =
                loginFeatureService.getFeatures(email, attemptId);

        return saveResult(email, features);
    }

    private Map<String, Object> saveResult(
            String email,
            LoginFeaturesResponse features
    ) {
        RuleDetectionResponse result =
                ruleDetectionService.evaluate(features);

        LoginMlScorer.Assessment ml = loginMlScorer.assess(features);

        DetectionResult saved =
                detectionResultRepository.saveAndFlush(
                        new DetectionResult(email, result, ml)
                );

        return Map.of(
                "detectionId", saved.getId(),
                "analyzedAt", saved.getAnalyzedAt(),
                "message", "탐지 결과가 저장되었습니다.",
                "result", result
        );
    }
}