package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import java.util.Optional;

/** Version 1 column order: failures, log1p(interval seconds), new IP, new UA. */
public final class LoginFeatureVector {
    private LoginFeatureVector() {}

    public static Optional<double[]> from(LoginFeaturesResponse f) {
        if (f == null) throw new IllegalArgumentException("Features required");
        if (f.failedAttemptsLast10Minutes() < 0 ||
                (f.secondsSincePreviousAttempt() != null && f.secondsSincePreviousAttempt() < 0))
            throw new IllegalArgumentException("Negative count or interval");
        if (!f.hasVerifiedHistory() || f.secondsSincePreviousAttempt() == null ||
                f.newIp() == null || f.newUserAgent() == null) return Optional.empty();
        return Optional.of(new double[] {
                f.failedAttemptsLast10Minutes(), Math.log1p(f.secondsSincePreviousAttempt()),
                f.newIp() ? 1 : 0, f.newUserAgent() ? 1 : 0
        });
    }
}
