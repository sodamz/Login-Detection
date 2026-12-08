package com.example.login_detection.service;

import com.example.login_detection.config.AccountPrincipal;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

@Service
public class AccountVerificationService {
    private static final Duration CODE_LIFETIME = Duration.ofMinutes(5);
    private static final Duration RATE_WINDOW = Duration.ofMinutes(15);
    private static final Duration RESEND_INTERVAL = Duration.ofSeconds(60);
    private static final int MAX_SENDS = 5;
    private static final int MAX_FAILURES = 5;

    private final EmailService emails;
    private final AccountCredentialService credentials;
    private final PasswordEncoder encoder;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    // Like login email verification, account challenges live on the application instance.
    private final Map<Long, State> accounts = new HashMap<>();

    @Autowired
    public AccountVerificationService(EmailService emails, AccountCredentialService credentials, PasswordEncoder encoder) {
        this(emails, credentials, encoder, Clock.systemUTC());
    }

    AccountVerificationService(EmailService emails, AccountCredentialService credentials, PasswordEncoder encoder, Clock clock) {
        this.emails = emails;
        this.credentials = credentials;
        this.encoder = encoder;
        this.clock = clock;
    }

    public synchronized void sendPasswordCode(AccountPrincipal principal, String sessionId) {
        begin(principal, sessionId, Stage.PASSWORD, null);
    }

    public synchronized void changePassword(
            AccountPrincipal principal, String sessionId, String code, String newPassword
    ) {
        credentials.validatePassword(newPassword);
        consume(principal, sessionId, Stage.PASSWORD, code);
        credentials.changePassword(principal, newPassword);
    }

    public synchronized void sendCurrentEmailCode(AccountPrincipal principal, String sessionId, String newEmail) {
        String destination = credentials.prepareEmail(principal, newEmail);
        begin(principal, sessionId, Stage.CURRENT_EMAIL, destination);
    }

    public synchronized void verifyCurrentEmail(AccountPrincipal principal, String sessionId, String code) {
        Challenge current = consume(principal, sessionId, Stage.CURRENT_EMAIL, code);
        var state = accounts.get(principal.accountId());
        send(principal, state, sessionId, Stage.NEW_EMAIL, current.newEmail(), code);
    }

    public synchronized void changeEmail(AccountPrincipal principal, String sessionId, String code) {
        Challenge current = consume(principal, sessionId, Stage.NEW_EMAIL, code);
        credentials.changeEmail(principal, current.newEmail());
    }

    /** Emails the current address a code that must accompany turning on the authenticator app. */
    public synchronized void sendTotpSetupCode(AccountPrincipal principal, String sessionId) {
        begin(principal, sessionId, Stage.TOTP_SETUP, null);
    }

    public synchronized void consumeTotpSetupCode(AccountPrincipal principal, String sessionId, String code) {
        consume(principal, sessionId, Stage.TOTP_SETUP, code);
    }

    /** Emails the current address a code that must accompany adding a passkey from account settings. */
    public synchronized void sendPasskeySetupCode(AccountPrincipal principal, String sessionId) {
        begin(principal, sessionId, Stage.PASSKEY_SETUP, null);
    }

    public synchronized void consumePasskeySetupCode(AccountPrincipal principal, String sessionId, String code) {
        consume(principal, sessionId, Stage.PASSKEY_SETUP, code);
    }

    private void begin(AccountPrincipal principal, String sessionId, Stage stage, String newEmail) {
        Instant now = clock.instant();
        removeExpiredStates(now);
        var state = accounts.computeIfAbsent(principal.accountId(), ignored -> new State(now.plus(RATE_WINDOW)));
        if (state.lastStartedAt != null && now.isBefore(state.lastStartedAt.plus(RESEND_INTERVAL))) {
            throw error(HttpStatus.TOO_MANY_REQUESTS, "재발송은 60초 후에 가능합니다.");
        }
        checkRate(state);
        state.lastStartedAt = now;
        send(principal, state, sessionId, stage, newEmail, null);
    }

    private void send(
            AccountPrincipal principal, State state, String sessionId, Stage stage, String newEmail, String previousCode
    ) {
        checkRate(state);
        state.sendCount++;
        String previousHash = state.challenge == null ? null : state.challenge.hash();
        state.challenge = null;
        String code;
        do {
            code = String.format(Locale.ROOT, "%06d", random.nextInt(1_000_000));
        } while (code.equals(previousCode) || (previousHash != null && encoder.matches(code, previousHash)));
        String hash = encoder.encode(code);
        String recipient = stage == Stage.NEW_EMAIL ? newEmail : principal.getUsername();

        try {
            emails.sendAccountChangeCode(recipient, code, stage.description);
        } catch (MailException failed) {
            throw error(HttpStatus.SERVICE_UNAVAILABLE, "메일을 발송하지 못했습니다. 잠시 후 다시 시도하세요.");
        }

        Instant expiresAt = clock.instant().plus(CODE_LIFETIME);
        if (expiresAt.isAfter(state.windowEndsAt)) {
            expiresAt = state.windowEndsAt;
        }
        state.challenge = new Challenge(sessionId, principal.securityRevision(), stage, newEmail, hash, expiresAt);
    }

    private Challenge consume(AccountPrincipal principal, String sessionId, Stage stage, String code) {
        Instant now = clock.instant();
        removeExpiredStates(now);
        var state = accounts.get(principal.accountId());
        if (state == null || state.challenge == null) {
            throw error(HttpStatus.BAD_REQUEST, "이 계정 변경의 인증번호를 먼저 요청하세요.");
        }
        Challenge challenge = state.challenge;
        if (!challenge.sessionId().equals(sessionId) || challenge.securityRevision() != principal.securityRevision()
                || challenge.stage() != stage) {
            throw error(HttpStatus.BAD_REQUEST, "이 계정 변경의 인증번호를 먼저 요청하세요.");
        }
        if (!now.isBefore(challenge.expiresAt())) {
            state.challenge = null;
            throw error(HttpStatus.BAD_REQUEST, "인증번호가 만료되었습니다. 다시 요청하세요.");
        }
        if (!encoder.matches(code, challenge.hash())) {
            state.failures++;
            if (state.failures >= MAX_FAILURES) {
                state.challenge = null;
                throw error(HttpStatus.TOO_MANY_REQUESTS, "인증 시도 횟수를 초과했습니다. 나중에 다시 시도하세요.");
            }
            throw error(HttpStatus.BAD_REQUEST, "인증번호가 올바르지 않습니다.");
        }
        state.challenge = null;
        return challenge;
    }

    private void removeExpiredStates(Instant now) {
        accounts.values().removeIf(state -> !now.isBefore(state.windowEndsAt));
    }

    private static void checkRate(State state) {
        if (state.sendCount >= MAX_SENDS || state.failures >= MAX_FAILURES) {
            throw error(HttpStatus.TOO_MANY_REQUESTS, "인증 요청 한도를 초과했습니다. 나중에 다시 시도하세요.");
        }
    }

    private static ResponseStatusException error(HttpStatus status, String message) {
        return new ResponseStatusException(status, message);
    }

    private enum Stage {
        PASSWORD("비밀번호 변경을 위한 인증번호입니다."),
        CURRENT_EMAIL("이메일 변경을 위해 현재 주소를 확인하는 인증번호입니다."),
        NEW_EMAIL("이메일 변경을 위해 새 주소를 확인하는 인증번호입니다."),
        TOTP_SETUP("인증 앱 등록을 위한 인증번호입니다."),
        PASSKEY_SETUP("패스키 등록을 위한 인증번호입니다.");

        private final String description;

        Stage(String description) {
            this.description = description;
        }
    }

    private record Challenge(
            String sessionId, long securityRevision, Stage stage, String newEmail, String hash, Instant expiresAt
    ) {
    }

    private static final class State {
        private final Instant windowEndsAt;
        private Instant lastStartedAt;
        private int sendCount;
        private int failures;
        private Challenge challenge;

        State(Instant windowEndsAt) {
            this.windowEndsAt = windowEndsAt;
        }
    }
}
