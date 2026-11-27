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
        Boolean newUserAgent
) {
}