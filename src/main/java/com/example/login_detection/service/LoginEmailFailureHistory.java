package com.example.login_detection.service;

import com.example.login_detection.entity.LoginEmailVerificationFailure;
import com.example.login_detection.repository.LoginEmailVerificationFailureRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;

@Service
public class LoginEmailFailureHistory {
    private static final Logger log = LoggerFactory.getLogger(LoginEmailFailureHistory.class);
    private static final ZoneId SEOUL = ZoneId.of("Asia/Seoul");
    private static final Duration WINDOW = Duration.ofMinutes(30);

    private final LoginEmailVerificationFailureRepository repository;

    public LoginEmailFailureHistory(LoginEmailVerificationFailureRepository repository) {
        this.repository = repository;
    }

    void record(Long accountId, Instant failedAt) {
        try {
            repository.saveAndFlush(new LoginEmailVerificationFailure(accountId, failedAt));
        } catch (DataAccessException | TransactionException exception) {
            log.warn("로그인 이메일 인증 실패 기록 저장 오류. 예외 유형={}", exception.getClass().getSimpleName());
        }
    }

    Long countBefore(String email, LocalDateTime attemptedAt) {
        Instant before = attemptedAt.atZone(SEOUL).toInstant();
        try {
            return repository.countBefore(email, before.minus(WINDOW), before);
        } catch (DataAccessException | TransactionException exception) {
            log.warn("로그인 이메일 인증 실패 기록 조회 오류. 예외 유형={}", exception.getClass().getSimpleName());
            return null;
        }
    }
}
