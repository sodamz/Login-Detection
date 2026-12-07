package com.example.login_detection.dto;

import java.time.LocalDateTime;

public record LoginFeaturesResponse(
        Long attemptId,
        LocalDateTime attemptedAt,
        long failedAttemptsLast10Minutes,
        Long secondsSincePreviousAttempt,
        long verifiedHistoryCount,
        boolean hasVerifiedHistory,
        Boolean newIp,
        Boolean newUserAgent,
        Boolean trustedDevice,
        AccountBehavior behavior
) {
    public record AccountBehavior(
            int confirmedLoginCount, Double hourFrequency, Double deviceFrequency, Double deviceHourFrequency
    ) {
        public boolean isAvailable() {
            return hourFrequency != null && deviceFrequency != null;
        }
    }

    public LoginFeaturesResponse(
            Long attemptId,
            LocalDateTime attemptedAt,
            long failedAttemptsLast10Minutes,
            Long secondsSincePreviousAttempt,
            long verifiedHistoryCount,
            boolean hasVerifiedHistory,
            Boolean newIp,
            Boolean newUserAgent
    ) {
        this(attemptId, attemptedAt, failedAttemptsLast10Minutes, secondsSincePreviousAttempt,
                verifiedHistoryCount, hasVerifiedHistory, newIp, newUserAgent, null);
    }

    public LoginFeaturesResponse(
            Long attemptId,
            LocalDateTime attemptedAt,
            long failedAttemptsLast10Minutes,
            Long secondsSincePreviousAttempt,
            long verifiedHistoryCount,
            boolean hasVerifiedHistory,
            Boolean newIp,
            Boolean newUserAgent,
            Boolean trustedDevice
    ) {
        this(attemptId, attemptedAt, failedAttemptsLast10Minutes, secondsSincePreviousAttempt,
                verifiedHistoryCount, hasVerifiedHistory, newIp, newUserAgent, trustedDevice, null);
    }
}