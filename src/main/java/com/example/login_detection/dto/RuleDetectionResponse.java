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
        LoginFeaturesResponse features
) {
}