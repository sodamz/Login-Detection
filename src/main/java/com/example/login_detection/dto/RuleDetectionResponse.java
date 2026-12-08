package com.example.login_detection.dto;

import java.util.List;

public record RuleDetectionResponse(
        Long attemptId,
        String ruleVersion,
        int riskScore,
        String riskLevel,
        boolean insufficientData,
        String recommendedAction,
        List<String> reasons,
        LoginFeaturesResponse features,
        // An allowed login the behaviour model finds unusual enough to report to the account owner.
        boolean notifyOwner
) {
    public RuleDetectionResponse withOwnerNotification() {
        return new RuleDetectionResponse(attemptId, ruleVersion, riskScore, riskLevel, insufficientData,
                recommendedAction, reasons, features, true);
    }
}