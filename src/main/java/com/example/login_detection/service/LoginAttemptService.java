package com.example.login_detection.service;

import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.repository.LoginAttemptRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

import java.util.Locale;
import java.util.Map;

@Service
public class LoginAttemptService {

    public static final String SESSION_ATTEMPT_ID = "LOGIN_ATTEMPT_ID";

    private static final Logger log =
            LoggerFactory.getLogger(LoginAttemptService.class);

    private final LoginAttemptRepository loginAttemptRepository;
    private final DetectionResultService detectionResultService;

    public LoginAttemptService(
            LoginAttemptRepository loginAttemptRepository,
            DetectionResultService detectionResultService
    ) {
        this.loginAttemptRepository = loginAttemptRepository;
        this.detectionResultService = detectionResultService;
    }

    public RuleDetectionResponse record(
            String email,
            HttpServletRequest request,
            boolean success
    ) {
        String normalizedEmail = email == null
                ? ""
                : email.trim().toLowerCase(Locale.ROOT);

        LoginAttempt attempt = new LoginAttempt(
                limit(normalizedEmail, 100),
                limit(request.getRemoteAddr(), 45),
                limit(request.getHeader("User-Agent"), 1000),
                success
        );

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

    private String limit(String value, int maxLength) {
        if (value == null) {
            return "";
        }

        return value.length() > maxLength
                ? value.substring(0, maxLength)
                : value;
    }
}