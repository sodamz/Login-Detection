package com.example.login_detection.service;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.dto.RuleDetectionResponse;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class RuleDetectionService {

    private final LoginFeatureService loginFeatureService;

    public RuleDetectionService(
            LoginFeatureService loginFeatureService
    ) {
        this.loginFeatureService = loginFeatureService;
    }

    public RuleDetectionResponse analyzeLatest(String email) {
        LoginFeaturesResponse features =
                loginFeatureService.getLatestFeatures(email);

        return evaluate(features);
    }

    public RuleDetectionResponse evaluate(
            LoginFeaturesResponse features
    ) {
        return evaluate(features, null);
    }

    /**
     * fingerprintMismatches counts browser characteristics on a trusted device that differ from those at its
     * last email verification (null when there is no baseline). Any mismatch turns an otherwise allowed login
     * into an email step-up. It never adds to the risk score or blocks on its own.
     */
    public RuleDetectionResponse evaluate(
            LoginFeaturesResponse features,
            Integer fingerprintMismatches
    ) {
        return evaluate(features, fingerprintMismatches, null);
    }

    /**
     * mlStepUp is the behaviour model's verdict from MlStepUpPolicy (null when not consulted). Like a fingerprint
     * mismatch, it only turns an otherwise allowed login into an email step-up.
     */
    public RuleDetectionResponse evaluate(
            LoginFeaturesResponse features,
            Integer fingerprintMismatches,
            Boolean mlStepUp
    ) {
        int score = 0;
        List<String> reasons = new ArrayList<>();

        long failures = features.failedAttemptsLast10Minutes();

        if (failures >= 5) {
            score += 60;
            reasons.add("직전 10분간 로그인 실패가 5회 이상입니다.");
        } else if (failures >= 3) {
            score += 30;
            reasons.add("직전 10분간 로그인 실패가 3회 이상입니다.");
        }

        if (Boolean.TRUE.equals(features.newIp())) {
            score += 20;
            reasons.add("검증된 과거 기록에 없는 IP입니다.");
        }

        if (Boolean.TRUE.equals(features.newUserAgent())) {
            score += 20;
            reasons.add("검증된 과거 기록에 없는 User-Agent입니다.");
        }

        boolean insufficientData =
                !features.hasVerifiedHistory()
                || features.newIp() == null
                || features.newUserAgent() == null;

        if (!features.hasVerifiedHistory()) {
            reasons.add("검증된 과거 로그인 기록이 없습니다.");
        } else if (features.newIp() == null
                || features.newUserAgent() == null) {
            reasons.add("IP 또는 User-Agent 비교 자료가 부족합니다.");
        }

        boolean untrustedDevice = Boolean.FALSE.equals(features.trustedDevice());
        if (untrustedDevice) {
            reasons.add("이메일 인증으로 등록된 기기인지 확인할 수 없습니다.");
        }

        boolean fingerprintChanged = Boolean.TRUE.equals(features.trustedDevice())
                && fingerprintMismatches != null && fingerprintMismatches > 0;
        if (fingerprintChanged) {
            reasons.add("신뢰 기기의 브라우저 특징이 마지막 이메일 인증 때와 " + fingerprintMismatches + "개 다릅니다.");
        }

        boolean mlRisk = Boolean.TRUE.equals(mlStepUp);
        if (mlRisk) {
            reasons.add("ML 행동 분석 점수가 추가 인증 기준 이상입니다.");
        }

        String riskLevel;
        String recommendedAction;

        if (score >= 60) {
            riskLevel = "DANGER";
            recommendedAction = "RESTRICT_ACCESS";
        } else if (score >= 30) {
            riskLevel = "SUSPICIOUS";
            recommendedAction = "REQUIRE_ADDITIONAL_AUTH";
        } else if (insufficientData) {
            riskLevel = "INSUFFICIENT_DATA";
            recommendedAction = "REQUIRE_ADDITIONAL_AUTH";
        } else if (untrustedDevice || fingerprintChanged || mlRisk) {
            riskLevel = "SUSPICIOUS";
            recommendedAction = "REQUIRE_ADDITIONAL_AUTH";
        } else {
            riskLevel = "NORMAL";
            recommendedAction = "ALLOW";
        }

        if (reasons.isEmpty()) {
            reasons.add("현재 규칙에서 위험 신호가 발견되지 않았습니다.");
        }

        return new RuleDetectionResponse(
                features.attemptId(),
                ruleVersion(features, fingerprintMismatches, mlStepUp),
                score,
                riskLevel,
                insufficientData,
                recommendedAction,
                List.copyOf(reasons),
                features,
                false
        );
    }

    private static String ruleVersion(
            LoginFeaturesResponse features, Integer fingerprintMismatches, Boolean mlStepUp
    ) {
        if (features.trustedDevice() == null) return "rules-v1";
        if (mlStepUp != null) return "rules-v4";
        return fingerprintMismatches == null ? "rules-v2" : "rules-v3";
    }
}
