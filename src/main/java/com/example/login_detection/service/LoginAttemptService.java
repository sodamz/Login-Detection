package com.example.login_detection.service;

import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.repository.LoginAttemptRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Map;

@Service
public class LoginAttemptService {

    public static final String SESSION_ATTEMPT_ID = "LOGIN_ATTEMPT_ID";
    /** Login form field with the password's key timings (see TypingRhythm). */
    public static final String TYPING_PARAMETER = "typing";
    private static final ZoneId SEOUL = ZoneId.of("Asia/Seoul");

    private static final Logger log =
            LoggerFactory.getLogger(LoginAttemptService.class);

    private final LoginAttemptRepository loginAttemptRepository;
    private final DetectionResultService detectionResultService;
    private final TrustedDeviceService trustedDeviceService;
    private final NetworkLocator networkLocator;

    public LoginAttemptService(
            LoginAttemptRepository loginAttemptRepository,
            DetectionResultService detectionResultService,
            TrustedDeviceService trustedDeviceService,
            NetworkLocator networkLocator
    ) {
        this.loginAttemptRepository = loginAttemptRepository;
        this.detectionResultService = detectionResultService;
        this.trustedDeviceService = trustedDeviceService;
        this.networkLocator = networkLocator;
    }

    /** Records a failed password attempt, noting whether it was the real password with a common typo. */
    public void recordFailure(String email, HttpServletRequest request, boolean typoNearMiss) {
        record(email, request, false, typoNearMiss);
    }

    public RuleDetectionResponse record(
            String email,
            HttpServletRequest request,
            boolean success
    ) {
        return record(email, request, success, null);
    }

    private RuleDetectionResponse record(
            String email,
            HttpServletRequest request,
            boolean success,
            Boolean typoNearMiss
    ) {
        String normalizedEmail = email == null
                ? ""
                : email.trim().toLowerCase(Locale.ROOT);

        Instant attemptedAt = Instant.now().truncatedTo(ChronoUnit.MICROS);
        var device = success ? trustedDeviceService.findTrustedDevice(normalizedEmail, request, attemptedAt) : null;
        Boolean trustedDevice = success ? device != null : null;
        LoginAttempt attempt = new LoginAttempt(
                limit(normalizedEmail, 100),
                limit(request.getRemoteAddr(), 45),
                limit(request.getHeader("User-Agent"), 1000),
                success,
                trustedDevice,
                device == null ? null : device.id(),
                LocalDateTime.ofInstant(attemptedAt, SEOUL),
                device == null ? null : device.enrollmentAgeSeconds(),
                device == null ? null : device.lastMfaAgeSeconds(),
                device == null ? null : device.fingerprintMismatches()
        );

        if (typoNearMiss != null) {
            attempt.recordTypoNearMiss(typoNearMiss);
        }
        attempt.recordNetwork(networkLocator.locate(request));
        if (success) {
            String password = request.getParameter("password");
            attempt.recordTypingRhythm(password == null ? null
                    : TypingRhythm.features(request.getParameter(TYPING_PARAMETER), password.length()));
        }

        LoginAttempt saved;

        try {
            saved = loginAttemptRepository.saveAndFlush(attempt);
        } catch (DataAccessException exception) {
            log.error(
                    "로그인 기록 저장 실패. 예외 유형: {}",
                    exception.getClass().getSimpleName()
            );
            return null;
        }

        try {
            Map<String, Object> savedResult =
                    detectionResultService.analyzeAndSave(
                            saved.getEmail(),
                            saved.getId()
                    );

            Object result = savedResult.get("result");

            if (result instanceof RuleDetectionResponse detection) {
                return detection;
            }

            log.error(
                    "자동 탐지 응답 형식 오류. attemptId={}",
                    saved.getId()
            );
            return null;

        } catch (RuntimeException exception) {
            log.error(
                    "자동 탐지 실패. attemptId={}, 예외 유형={}",
                    saved.getId(),
                    exception.getClass().getSimpleName()
            );
            return null;
        }
    }

    // Feed the behavior profile only after the request has received full access.
    public void confirmSuccessfulLogin(String email, Long attemptId, Long enrolledDeviceId) {
        try {
            loginAttemptRepository.confirmBehavior(email, attemptId, enrolledDeviceId, LocalDateTime.now(SEOUL));
        } catch (DataAccessException | TransactionException exception) {
            log.warn("로그인 행동 이력을 저장할 수 없습니다. attemptId={}", attemptId);
        }
    }

    private String limit(String value, int maxLength) {
        if (value == null) {
            return "";
        }

        return value.length() > maxLength
                ? value.substring(0, maxLength)
                : value;
    }
}