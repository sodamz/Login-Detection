package com.example.login_detection.service;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.dto.LoginFeaturesResponse.AccountBehavior;
import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.entity.TrustStatus;
import com.example.login_detection.repository.LoginAttemptRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

@Service
public class LoginFeatureService {

    private static final int FAILURE_WINDOW_MINUTES = 10;
    private static final int BEHAVIOR_WINDOW_DAYS = 30;
    private static final int MIN_CONFIRMED_LOGINS = 5;
    private static final int HOURS_PER_BUCKET = 4;

    record DetectionFeatures(
            LoginFeaturesResponse features,
            Long otherAccountsFailedSameIp,
            Long trustedDeviceAgeSeconds,
            Long trustedDeviceLastMfaAgeSeconds,
            Integer deviceFingerprintMismatches,
            // Failures in the failure window that PasswordTypoChecker did not recognise as typos.
            long unexplainedFailures
    ) {
    }

    private final LoginAttemptRepository loginAttemptRepository;

    public LoginFeatureService(
            LoginAttemptRepository loginAttemptRepository
    ) {
        this.loginAttemptRepository = loginAttemptRepository;
    }

    @Transactional(readOnly = true)
    public LoginFeaturesResponse getLatestFeatures(String email) {
        return calculate(findLatestAttempt(email));
    }

    @Transactional(readOnly = true)
    public LoginFeaturesResponse getFeatures(String email, Long attemptId) {
        return calculate(findAttempt(email, attemptId));
    }

    @Transactional(readOnly = true)
    DetectionFeatures getLatestDetectionFeatures(String email) {
        return calculateForDetection(findLatestAttempt(email));
    }

    @Transactional(readOnly = true)
    DetectionFeatures getDetectionFeatures(String email, Long attemptId) {
        return calculateForDetection(findAttempt(email, attemptId));
    }

    private LoginAttempt findLatestAttempt(String email) {
        return loginAttemptRepository.findFirstByEmailOrderByAttemptedAtDescIdDesc(email)
                .orElseThrow(this::notFound);
    }

    private LoginAttempt findAttempt(String email, Long attemptId) {
        return loginAttemptRepository.findById(attemptId)
                .filter(attempt -> attempt.getEmail().equals(email))
                .orElseThrow(this::notFound);
    }

    private DetectionFeatures calculateForDetection(LoginAttempt current) {
        List<LoginAttempt> previous = previousAttempts(current);
        LoginFeaturesResponse features = calculate(current, previous);
        LocalDateTime at = current.getAttemptedAt();
        long unexplainedFailures = recentFailures(previous, at)
                .filter(attempt -> !Boolean.TRUE.equals(attempt.getTypoNearMiss()))
                .count();
        Long otherAccounts = current.isSuccess() && hasText(current.getIpAddress())
                ? loginAttemptRepository.countOtherAccountsWithFailures(
                        current.getEmail(), current.getIpAddress(), at.minusMinutes(FAILURE_WINDOW_MINUTES), at, current.getId())
                : null;
        return new DetectionFeatures(features, otherAccounts,
                current.getTrustedDeviceAgeSeconds(), current.getTrustedDeviceLastMfaAgeSeconds(),
                current.getDeviceFingerprintMismatches(), unexplainedFailures);
    }

    private List<LoginAttempt> previousAttempts(LoginAttempt current) {
        return loginAttemptRepository.findPreviousAttempts(
                current.getEmail(),
                current.getAttemptedAt(),
                current.getId()
        );
    }

    private static java.util.stream.Stream<LoginAttempt> recentFailures(List<LoginAttempt> previous, LocalDateTime at) {
        LocalDateTime windowStart = at.minusMinutes(FAILURE_WINDOW_MINUTES);
        return previous.stream()
                .filter(attempt -> !attempt.isSuccess())
                .filter(attempt -> !attempt.getAttemptedAt().isBefore(windowStart));
    }

    private LoginFeaturesResponse calculate(LoginAttempt current) {
        return calculate(current, previousAttempts(current));
    }

    private LoginFeaturesResponse calculate(LoginAttempt current, List<LoginAttempt> previous) {

        long failedAttemptsLast10Minutes = recentFailures(previous, current.getAttemptedAt()).count();

        Long secondsSincePreviousAttempt = previous.isEmpty()
                ? null
                : Duration.between(
                previous.getFirst().getAttemptedAt(),
                current.getAttemptedAt()
        ).getSeconds();

        List<LoginAttempt> verifiedHistory = previous.stream()
                .filter(LoginAttempt::isSuccess)
                .filter(attempt ->
                        attempt.getTrustStatus() == TrustStatus.VERIFIED)
                .toList();

        List<LoginAttempt> ipHistory = verifiedHistory.stream()
                .filter(attempt -> hasText(attempt.getIpAddress()))
                .toList();

        Boolean newIp = null;

        if (hasText(current.getIpAddress()) && !ipHistory.isEmpty()) {
            newIp = ipHistory.stream()
                    .noneMatch(attempt ->
                            attempt.getIpAddress()
                                    .equals(current.getIpAddress()));
        }

        List<LoginAttempt> userAgentHistory = verifiedHistory.stream()
                .filter(attempt -> hasText(attempt.getUserAgent()))
                .toList();

        Boolean newUserAgent = null;

        if (hasText(current.getUserAgent())
                && !userAgentHistory.isEmpty()) {
            newUserAgent = userAgentHistory.stream()
                    .noneMatch(attempt ->
                            attempt.getUserAgent()
                                    .equals(current.getUserAgent()));
        }

        return new LoginFeaturesResponse(
                current.getId(),
                current.getAttemptedAt(),
                failedAttemptsLast10Minutes,
                secondsSincePreviousAttempt,
                verifiedHistory.size(),
                !verifiedHistory.isEmpty(),
                newIp,
                newUserAgent,
                current.getTrustedDevice(),
                accountBehavior(current, previous)
        );
    }

    private AccountBehavior accountBehavior(LoginAttempt current, List<LoginAttempt> previous) {
        LocalDateTime at = current.getAttemptedAt();
        LocalDateTime from = at.minusDays(BEHAVIOR_WINDOW_DAYS);
        var confirmed = previous.stream()
                .filter(attempt -> !attempt.getAttemptedAt().isBefore(from))
                .filter(attempt -> attempt.getBehaviorConfirmedAt() != null
                        && attempt.getBehaviorConfirmedAt().isBefore(at))
                .toList();
        int count = confirmed.size();
        if (count < MIN_CONFIRMED_LOGINS) {
            return new AccountBehavior(count, null, null, null);
        }

        int hourBucket = at.getHour() / HOURS_PER_BUCKET;
        long matchingHour = confirmed.stream()
                .filter(attempt -> attempt.getAttemptedAt().getHour() / HOURS_PER_BUCKET == hourBucket)
                .count();
        double hourFrequency = (double) matchingHour / count;

        var knownDeviceLogins = confirmed.stream()
                .filter(attempt -> attempt.getBehaviorDeviceId() != null)
                .toList();
        Double deviceFrequency = null;
        Double deviceHourFrequency = null;
        if (knownDeviceLogins.size() >= MIN_CONFIRMED_LOGINS && current.getTrustedDevice() != null) {
            if (!current.getTrustedDevice()) {
                deviceFrequency = 0.0;
            } else if (current.getBehaviorDeviceId() != null) {
                var currentDeviceLogins = knownDeviceLogins.stream()
                        .filter(attempt -> current.getBehaviorDeviceId().equals(attempt.getBehaviorDeviceId()))
                        .toList();
                deviceFrequency = (double) currentDeviceLogins.size() / knownDeviceLogins.size();
                if (!currentDeviceLogins.isEmpty()) {
                    long deviceHourMatches = currentDeviceLogins.stream()
                            .filter(attempt -> attempt.getAttemptedAt().getHour() / HOURS_PER_BUCKET == hourBucket)
                            .count();
                    deviceHourFrequency = (double) deviceHourMatches / currentDeviceLogins.size();
                }
            }
        }
        return new AccountBehavior(count, hourFrequency, deviceFrequency, deviceHourFrequency);
    }

    private ResponseStatusException notFound() {
        return new ResponseStatusException(
                HttpStatus.NOT_FOUND,
                "로그인 기록을 찾을 수 없습니다."
        );
    }

    private boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
