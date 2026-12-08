package com.example.login_detection.dto;

import java.util.List;

public record LoginHistoryResponse(
        String status,
        Attempt currentAttempt,
        List<Attempt> attempts
) {
    public record Attempt(
            Long attemptId,
            String attemptedAt,
            String browser,
            Outcome outcome,
            EmailVerification emailVerification,
            // Where the login came from, e.g. "도쿄 · 가정·회사 인터넷"; null when unknown.
            String network
    ) {
    }

    public enum Outcome {
        AUTHENTICATED,
        MFA_REQUIRED,
        ACCESS_RESTRICTED,
        FAILED,
        UNKNOWN
    }

    public enum EmailVerification {
        VERIFIED,
        REQUIRED,
        NOT_REQUIRED,
        NOT_APPLICABLE,
        UNKNOWN
    }
}
