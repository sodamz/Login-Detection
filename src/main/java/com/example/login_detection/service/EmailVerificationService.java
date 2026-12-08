package com.example.login_detection.service;

import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.entity.TrustStatus;
import com.example.login_detection.repository.LoginAttemptRepository;
import com.example.login_detection.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

@Service
public class EmailVerificationService {

    private static final Duration CODE_LIFETIME = Duration.ofMinutes(5);
    private static final Duration WINDOW = Duration.ofMinutes(15);
    private static final Duration RESEND_INTERVAL = Duration.ofSeconds(60);

    private final EmailService emailService;
    private final UserRepository userRepository;
    private final LoginAttemptRepository attemptRepository;
    private final PasswordEncoder passwordEncoder;
    private final TransactionTemplate transactionTemplate;
    private final LoginEmailFailureHistory failureHistory;

    private final SecureRandom random = new SecureRandom();

    // 단일 서버용: 서버를 재시작하면 인증번호와 제한 정보가 사라짐
    private final Map<String, AccountState> states = new HashMap<>();

    public EmailVerificationService(
            EmailService emailService,
            UserRepository userRepository,
            LoginAttemptRepository attemptRepository,
            PasswordEncoder passwordEncoder,
            PlatformTransactionManager transactionManager,
            LoginEmailFailureHistory failureHistory
    ) {
        this.emailService = emailService;
        this.userRepository = userRepository;
        this.attemptRepository = attemptRepository;
        this.passwordEncoder = passwordEncoder;
        this.transactionTemplate =
                new TransactionTemplate(transactionManager);
        this.failureHistory = failureHistory;
    }

    public synchronized void send(
            String email,
            Long attemptId,
            String sessionId
    ) {
        Instant now = Instant.now();
        removeExpiredStates(now);

        requireEligibleAttempt(email, attemptId);

        var user = userRepository.findByEmail(email)
                .orElseThrow(() -> error(
                        HttpStatus.UNAUTHORIZED,
                        "사용자를 찾을 수 없습니다."
                ));

        AccountState state = states.computeIfAbsent(
                email,
                ignored -> new AccountState(now)
        );

        checkFailureLimit(state);

        if (state.sendCount >= 5) {
            throw error(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "인증번호 발송 횟수를 초과했습니다. 나중에 다시 시도하세요."
            );
        }

        if (state.lastSentAt != null
                && now.isBefore(
                        state.lastSentAt.plus(RESEND_INTERVAL)
                )) {
            throw error(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "재발송은 60초 후에 가능합니다."
            );
        }

        // 메일 발송 실패에도 요청 횟수를 계산해 반복 요청을 제한
        state.sendCount++;
        state.lastSentAt = now;

        // 재발송 요청 시 이전 번호는 즉시 무효
        state.challenge = null;

        String code = String.format(
                Locale.ROOT,
                "%06d",
                random.nextInt(1_000_000)
        );

        String codeHash = passwordEncoder.encode(code);

        try {
            emailService.sendVerificationCode(user.getEmail(), code);
        } catch (MailException exception) {
            throw error(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "메일을 발송하지 못했습니다. 잠시 후 다시 시도하세요."
            );
        }

        // 제한 구간이 끝나면 해당 인증번호도 만료
        Instant expiresAt = Instant.now().plus(CODE_LIFETIME);
        Instant windowEnd = state.windowStartedAt.plus(WINDOW);

        if (expiresAt.isAfter(windowEnd)) {
            expiresAt = windowEnd;
        }

        state.challenge = new Challenge(
                attemptId,
                sessionId,
                user.getId(),
                codeHash,
                expiresAt
        );
    }

    public synchronized void verify(
            String email,
            Long attemptId,
            String sessionId,
            String code
    ) {
        Instant now = Instant.now();
        removeExpiredStates(now);

        AccountState state = states.get(email);

        if (state == null) {
            throw error(
                    HttpStatus.BAD_REQUEST,
                    "인증번호를 먼저 요청하세요."
            );
        }

        checkFailureLimit(state);

        Challenge challenge = state.challenge;

        if (challenge == null
                || !challenge.attemptId().equals(attemptId)
                || !challenge.sessionId().equals(sessionId)) {
            throw error(
                    HttpStatus.BAD_REQUEST,
                    "이 로그인에서 발급한 인증번호가 없습니다."
            );
        }

        if (!now.isBefore(challenge.expiresAt())) {
            state.challenge = null;

            throw error(
                    HttpStatus.BAD_REQUEST,
                    "인증번호가 만료되었습니다. 다시 요청하세요."
            );
        }

        boolean validFormat = code != null && code.matches("[0-9]{6}");
        boolean correct = validFormat && passwordEncoder.matches(code, challenge.codeHash());

        if (!correct) {
            state.failedCount++;
            if (validFormat) {
                failureHistory.record(challenge.accountId(), now);
            }

            if (state.failedCount >= 5) {
                state.challenge = null;

                throw error(
                        HttpStatus.TOO_MANY_REQUESTS,
                        "5회 잘못 입력했습니다. 나중에 다시 시도하세요."
                );
            }

            throw error(
                    HttpStatus.BAD_REQUEST,
                    "인증번호가 올바르지 않습니다."
            );
        }

        // 먼저 소비해서 동일 번호의 중복 사용을 차단
        state.challenge = null;

        markLoginVerified(email, attemptId);
    }

    /**
     * Marks a pending login as verified after a second factor (email code or authenticator app) succeeded.
     * Returns only after the database has stored it.
     */
    public void markLoginVerified(String email, Long attemptId) {
        transactionTemplate.executeWithoutResult(status -> {
            LoginAttempt attempt =
                    requireEligibleAttempt(email, attemptId);

            attempt.markVerified();
            attemptRepository.saveAndFlush(attempt);
        });
    }

    private LoginAttempt requireEligibleAttempt(
            String email,
            Long attemptId
    ) {
        LoginAttempt attempt = attemptRepository.findById(attemptId)
                .orElseThrow(() -> error(
                        HttpStatus.FORBIDDEN,
                        "로그인 기록을 확인할 수 없습니다."
                ));

        if (!attempt.getEmail().equals(email)
                || !attempt.isSuccess()
                || attempt.getTrustStatus() != TrustStatus.UNVERIFIED) {
            throw error(
                    HttpStatus.FORBIDDEN,
                    "추가 인증 가능한 로그인 기록이 아닙니다."
            );
        }

        LocalDateTime now =
                LocalDateTime.now(ZoneId.of("Asia/Seoul"));

        if (!now.isBefore(
                attempt.getAttemptedAt().plusMinutes(15)
        )) {
            throw error(
                    HttpStatus.FORBIDDEN,
                    "추가 인증 시간이 지났습니다. 다시 로그인하세요."
            );
        }

        return attempt;
    }

    private void checkFailureLimit(AccountState state) {
        if (state.failedCount >= 5) {
            throw error(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "인증 시도 횟수를 초과했습니다. 나중에 다시 시도하세요."
            );
        }
    }

    private void removeExpiredStates(Instant now) {
        states.entrySet().removeIf(entry ->
                !now.isBefore(
                        entry.getValue().windowStartedAt.plus(WINDOW)
                )
        );
    }

    private static ResponseStatusException error(
            HttpStatus status,
            String message
    ) {
        return new ResponseStatusException(status, message);
    }

    private static class AccountState {

        private final Instant windowStartedAt;
        private Instant lastSentAt;
        private int sendCount;
        private int failedCount;
        private Challenge challenge;

        private AccountState(Instant windowStartedAt) {
            this.windowStartedAt = windowStartedAt;
        }
    }

    private record Challenge(
            Long attemptId,
            String sessionId,
            Long accountId,
            String codeHash,
            Instant expiresAt
    ) {
    }
}
