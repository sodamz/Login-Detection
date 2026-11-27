package com.example.login_detection.service;

import com.example.login_detection.dto.LoginFeaturesResponse;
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

    private final LoginAttemptRepository loginAttemptRepository;

    public LoginFeatureService(
            LoginAttemptRepository loginAttemptRepository
    ) {
        this.loginAttemptRepository = loginAttemptRepository;
    }

    @Transactional(readOnly = true)
    public LoginFeaturesResponse getLatestFeatures(String email) {
        LoginAttempt current = loginAttemptRepository
                .findFirstByEmailOrderByAttemptedAtDescIdDesc(email)
                .orElseThrow(this::notFound);

        return calculate(current);
    }

    @Transactional(readOnly = true)
    public LoginFeaturesResponse getFeatures(
            String email,
            Long attemptId
    ) {
        LoginAttempt current = loginAttemptRepository
                .findById(attemptId)
                .filter(attempt -> attempt.getEmail().equals(email))
                .orElseThrow(this::notFound);

        return calculate(current);
    }

    private LoginFeaturesResponse calculate(LoginAttempt current) {

        List<LoginAttempt> previous =
                loginAttemptRepository.findPreviousAttempts(
                        current.getEmail(),
                        current.getAttemptedAt(),
                        current.getId()
                );

        LocalDateTime tenMinutesAgo =
                current.getAttemptedAt().minusMinutes(10);

        long failedAttemptsLast10Minutes = previous.stream()
                .filter(attempt -> !attempt.isSuccess())
                .filter(attempt ->
                        !attempt.getAttemptedAt().isBefore(tenMinutesAgo))
                .count();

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
                newUserAgent
        );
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