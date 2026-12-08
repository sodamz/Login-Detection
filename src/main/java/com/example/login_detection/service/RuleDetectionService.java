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
        return evaluate(features, fingerprintMismatches, mlStepUp, null);
    }

    /**
     * unexplainedFailures counts recent password failures that were not the real password with a common typo
     * (null when not checked). On a trusted device any such failure turns an otherwise allowed login into a
     * step-up: an attacker's guesses are not typos of the real password. It never adds to the risk score.
     */
    public RuleDetectionResponse evaluate(
            LoginFeaturesResponse features,
            Integer fingerprintMismatches,
            Boolean mlStepUp,
            Long unexplainedFailures
    ) {
        return evaluate(features, fingerprintMismatches, mlStepUp, unexplainedFailures, null);
    }

    /**
     * mlConfirmsSingleMismatch is MlStepUpPolicy's verdict on a single fingerprint mismatch (null when not
     * consulted). When false, a login whose only browser change is one attribute stays allowed: monitors and
     * time zones change often, so one difference on an otherwise ordinary login is not worth a code.
     * Two or more differences always step up.
     */
    public RuleDetectionResponse evaluate(
            LoginFeaturesResponse features,
            Integer fingerprintMismatches,
            Boolean mlStepUp,
            Long unexplainedFailures,
            Boolean mlConfirmsSingleMismatch
    ) {
        return evaluate(features, fingerprintMismatches, mlStepUp, unexplainedFailures, mlConfirmsSingleMismatch, null);
    }

    /**
     * network compares the login's network with the account's confirmed logins (null when not checked): a new
     * country, a far place, an unseen cloud/VPN network or impossible travel turns an otherwise allowed login into
     * an email step-up. Like the other signals it never adds to the risk score.
     */
    public RuleDetectionResponse evaluate(
            LoginFeaturesResponse features,
            Integer fingerprintMismatches,
            Boolean mlStepUp,
            Long unexplainedFailures,
            Boolean mlConfirmsSingleMismatch,
            NetworkSignalService.Assessment network
    ) {
        return evaluate(features, fingerprintMismatches, mlStepUp, unexplainedFailures, mlConfirmsSingleMismatch,
                network, null);
    }

    /**
     * typing compares how the password was typed with the account's confirmed logins (null when not checked).
     * An unusual rhythm, or no rhythm after a streak of typed logins, turns an otherwise allowed login into an
     * email step-up. It never adds to the risk score.
     */
    public RuleDetectionResponse evaluate(
            LoginFeaturesResponse features,
            Integer fingerprintMismatches,
            Boolean mlStepUp,
            Long unexplainedFailures,
            Boolean mlConfirmsSingleMismatch,
            NetworkSignalService.Assessment network,
            TypingRhythmPolicy.Assessment typing
    ) {
        return evaluate(features, fingerprintMismatches, mlStepUp, unexplainedFailures, mlConfirmsSingleMismatch,
                network, typing, null);
    }

    /**
     * youngAccountNewIp is YoungAccountPolicy's verdict (null when switched off): a new IP while the account has few
     * confirmed logins turns an otherwise allowed login into an email step-up. It never adds to the risk score.
     */
    public RuleDetectionResponse evaluate(
            LoginFeaturesResponse features,
            Integer fingerprintMismatches,
            Boolean mlStepUp,
            Long unexplainedFailures,
            Boolean mlConfirmsSingleMismatch,
            NetworkSignalService.Assessment network,
            TypingRhythmPolicy.Assessment typing,
            Boolean youngAccountNewIp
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

        boolean anyMismatch = Boolean.TRUE.equals(features.trustedDevice())
                && fingerprintMismatches != null && fingerprintMismatches > 0;
        boolean fingerprintChanged = anyMismatch
                && (fingerprintMismatches > 1 || !Boolean.FALSE.equals(mlConfirmsSingleMismatch));
        if (fingerprintChanged) {
            reasons.add("신뢰 기기의 브라우저 특징이 인증된 값과 " + fingerprintMismatches + "개 다릅니다.");
        } else if (anyMismatch) {
            reasons.add("신뢰 기기의 브라우저 특징 1개가 다르지만, ML 행동 분석상 평소와 비슷해 추가 인증하지 않습니다.");
        }

        boolean guessedPassword = Boolean.TRUE.equals(features.trustedDevice())
                && unexplainedFailures != null && unexplainedFailures > 0;
        if (guessedPassword) {
            reasons.add("직전 10분간 오타로 보기 어려운 비밀번호 실패가 " + unexplainedFailures + "회 있습니다.");
        }

        boolean mlRisk = Boolean.TRUE.equals(mlStepUp);
        if (mlRisk) {
            reasons.add("ML 행동 분석 점수가 추가 인증 기준 이상입니다.");
        }

        boolean networkRisk = network != null && network.stepUp();
        if (network != null) {
            reasons.addAll(network.reasons());
        }
        boolean typingRisk = typing != null && typing.stepUp();
        if (typing != null) {
            reasons.addAll(typing.reasons());
        }

        boolean youngAccountRisk = Boolean.TRUE.equals(youngAccountNewIp);
        if (youngAccountRisk) {
            reasons.add("인증된 로그인이 아직 " + YoungAccountPolicy.CONFIRMED_LOGINS
                    + "회 미만인 새 계정이 처음 보는 IP에서 접속했습니다(신규 계정 보호 기간).");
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
        } else if (untrustedDevice || fingerprintChanged || mlRisk || guessedPassword || networkRisk || typingRisk
                || youngAccountRisk) {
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
                ruleVersion(features, fingerprintMismatches, mlStepUp, unexplainedFailures, mlConfirmsSingleMismatch, network, typing,
                        youngAccountNewIp),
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
            LoginFeaturesResponse features, Integer fingerprintMismatches, Boolean mlStepUp, Long unexplainedFailures,
            Boolean mlConfirmsSingleMismatch, NetworkSignalService.Assessment network,
            TypingRhythmPolicy.Assessment typing, Boolean youngAccountNewIp
    ) {
        if (features.trustedDevice() == null) return "rules-v1";
        if (youngAccountNewIp != null) return "rules-v9";
        if (typing != null) return "rules-v8";
        if (network != null) return "rules-v7";
        if (mlConfirmsSingleMismatch != null) return "rules-v6";
        if (unexplainedFailures != null) return "rules-v5";
        if (mlStepUp != null) return "rules-v4";
        return fingerprintMismatches == null ? "rules-v2" : "rules-v3";
    }
}
