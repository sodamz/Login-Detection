package com.example.login_detection.dto;

import java.util.List;

/** What the admin detection dashboard shows. Emails and IP addresses arrive already masked. */
public record AdminDashboardResponse(
        String generatedAt,
        int windowHours,
        Totals totals,
        List<SignalCount> signals,
        List<Attempt> recent
) {
    /**
     * analyzed: logins with the right password that the rules judged. allowed + stepUp + restricted = analyzed.
     * stepUpVerified: of the stepUp ones, how many then passed the email code.
     * failedPasswords: attempts with a wrong password (not analysed by the rules).
     */
    public record Totals(long analyzed, long allowed, long stepUp, long restricted, long stepUpVerified,
                         long failedPasswords) {
    }

    public record SignalCount(String key, String label, long count) {
    }

    /**
     * One login attempt. decision is ALLOW, REQUIRE_ADDITIONAL_AUTH, RESTRICT_ACCESS, FAILED_PASSWORD or
     * UNKNOWN; riskScore, riskLevel, mlScore and reasons are null for a wrong password. mlCutoffRatio is mlScore
     * divided by that model's step-up cutoff: 1 or more means the model alone asked for a step-up. It is null when
     * the model gave no score or ML step-up is off.
     */
    public record Attempt(
            long attemptId,
            String attemptedAt,
            String email,
            String ipAddress,
            String network,
            String browser,
            String decision,
            boolean emailVerified,
            Integer riskScore,
            String riskLevel,
            Double mlScore,
            Double mlCutoffRatio,
            List<String> signals,
            List<String> reasons
    ) {
    }
}
