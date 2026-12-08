package com.example.login_detection.service;

import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.entity.TotpRecoveryCode;
import com.example.login_detection.entity.User;
import com.example.login_detection.repository.TotpRecoveryCodeRepository;
import com.example.login_detection.repository.UserRepository;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Authenticator-app second factor. Once enabled, it replaces email codes for login step-up, and password changes,
 * email changes and turning it off require it as well, so an attacker who controls the mailbox is not enough.
 * Turning it on also requires an email code, so a session that reached the account without either factor cannot
 * lock the owner out by enrolling its own app.
 */
@Service
public class TotpService {
    static final String PENDING_SECRET = "PENDING_TOTP_SECRET";
    static final String ISSUER = "Login Detection";
    static final int RECOVERY_CODES = 8;
    private static final int MAX_FAILURES = 5;
    private static final Duration FAILURE_WINDOW = Duration.ofMinutes(15);
    private static final String RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";

    private final UserRepository users;
    private final TotpRecoveryCodeRepository recoveryCodes;
    private final AccountVerificationService emailCodes;
    private final LoginEmailFailureHistory failureHistory;
    private final TransactionTemplate transaction;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    // Like the email challenges, failure limits live on the application instance.
    private final Map<Long, Failures> failures = new HashMap<>();

    @Autowired
    public TotpService(
            UserRepository users, TotpRecoveryCodeRepository recoveryCodes, AccountVerificationService emailCodes,
            LoginEmailFailureHistory failureHistory, PlatformTransactionManager transactionManager
    ) {
        this(users, recoveryCodes, emailCodes, failureHistory, transactionManager, Clock.systemUTC());
    }

    TotpService(
            UserRepository users, TotpRecoveryCodeRepository recoveryCodes, AccountVerificationService emailCodes,
            LoginEmailFailureHistory failureHistory, PlatformTransactionManager transactionManager, Clock clock
    ) {
        this.users = users;
        this.recoveryCodes = recoveryCodes;
        this.emailCodes = emailCodes;
        this.failureHistory = failureHistory;
        this.transaction = new TransactionTemplate(transactionManager);
        this.clock = clock;
    }

    public record Setup(String secret, String otpauthUri) {
    }

    public record Status(boolean enabled, long recoveryCodesLeft) {
    }

    public boolean isEnabled(Long accountId) {
        return users.findById(accountId).map(User::isTotpEnabled).orElse(false);
    }

    public Status status(AccountPrincipal principal) {
        boolean enabled = isEnabled(principal.accountId());
        return new Status(enabled, enabled ? recoveryCodes.countByUserIdAndUsedAtIsNull(principal.accountId()) : 0);
    }

    /** Creates a secret for this session and emails the current address the code that confirms enrollment. */
    public Setup start(AccountPrincipal principal, HttpSession session) {
        if (isEnabled(principal.accountId())) {
            throw error(HttpStatus.CONFLICT, "인증 앱이 이미 등록되어 있습니다.");
        }
        emailCodes.sendTotpSetupCode(principal, session.getId());
        String secret = TotpCodes.newSecret(random);
        session.setAttribute(PENDING_SECRET, secret);
        return new Setup(secret, TotpCodes.uri(ISSUER, principal.getUsername(), secret));
    }

    /**
     * Enables the app once it has produced a valid code and the emailed code matches. Returns the recovery codes,
     * which are shown only this once. Every session of the account, this one included, ends afterwards.
     */
    public List<String> enable(AccountPrincipal principal, HttpSession session, String emailCode, String appCode) {
        if (!(session.getAttribute(PENDING_SECRET) instanceof String secret)) {
            throw error(HttpStatus.BAD_REQUEST, "인증 앱 등록을 처음부터 다시 시작하세요.");
        }
        Long accountId = principal.accountId();
        checkFailures(accountId);
        // Check the app code first, so a mistyped app code does not use up the emailed one.
        long step = TotpCodes.match(secret, appCode, clock.instant(), Long.MIN_VALUE);
        if (step < 0) {
            fail(accountId, "인증 앱의 6자리 코드가 올바르지 않습니다. 앱 시간이 맞는지 확인하세요.");
        }
        emailCodes.consumeTotpSetupCode(principal, session.getId(), emailCode);

        var codes = newRecoveryCodes();
        transaction.executeWithoutResult(status -> {
            User user = users.findLockedById(accountId).filter(principal::isCurrent)
                    .orElseThrow(() -> error(HttpStatus.UNAUTHORIZED, "다시 로그인하세요."));
            if (user.isTotpEnabled()) {
                throw error(HttpStatus.CONFLICT, "인증 앱이 이미 등록되어 있습니다.");
            }
            user.enableTotp(secret, step);
            recoveryCodes.deleteByUserId(accountId);
            for (String code : codes) {
                recoveryCodes.save(new TotpRecoveryCode(accountId, hash(accountId, code)));
            }
        });
        session.removeAttribute(PENDING_SECRET);
        clearFailures(accountId);
        return codes;
    }

    /** Second factor for a pending login. Accepts an app code or an unused recovery code. */
    public void verifyForLogin(Long accountId, String code) {
        verify(accountId, code);
    }

    /** Required before password or email changes on accounts that use the app; a no-op for others. */
    public void requireForSensitiveAction(AccountPrincipal principal, String code) {
        if (!isEnabled(principal.accountId())) {
            return;
        }
        if (code == null || code.isBlank()) {
            throw error(HttpStatus.BAD_REQUEST, "인증 앱의 6자리 코드나 복구 코드를 입력하세요.");
        }
        verify(principal.accountId(), code);
    }

    /** Turns the app off. Requires an app or recovery code; ends every session of the account. */
    public void disable(AccountPrincipal principal, String code) {
        if (!isEnabled(principal.accountId())) {
            throw error(HttpStatus.CONFLICT, "등록된 인증 앱이 없습니다.");
        }
        verify(principal.accountId(), code);
        transaction.executeWithoutResult(status -> {
            User user = users.findLockedById(principal.accountId())
                    .orElseThrow(() -> error(HttpStatus.UNAUTHORIZED, "다시 로그인하세요."));
            user.disableTotp();
            recoveryCodes.deleteByUserId(principal.accountId());
        });
    }

    private void verify(Long accountId, String code) {
        checkFailures(accountId);
        Instant now = clock.instant();
        String normalized = code == null ? "" : code.trim();
        boolean accepted = Boolean.TRUE.equals(transaction.execute(status -> {
            User user = users.findLockedById(accountId).orElse(null);
            if (user == null || !user.isTotpEnabled()) {
                return false;
            }
            if (normalized.matches("[0-9]{6}")) {
                long step = TotpCodes.match(user.getTotpSecret(), normalized, now, user.getTotpLastStep());
                if (step < 0) {
                    return false;
                }
                user.recordTotpStep(step);
                return true;
            }
            String recovery = normalizeRecovery(normalized);
            if (recovery == null) {
                return false;
            }
            var stored = recoveryCodes.findFirstByUserIdAndCodeHashAndUsedAtIsNull(accountId, hash(accountId, recovery));
            stored.ifPresent(found -> found.markUsed(now));
            return stored.isPresent();
        }));
        if (!accepted) {
            if (normalized.matches("[0-9]{6}")) {
                // Wrong second-factor codes feed the same ML feature as wrong email codes.
                failureHistory.record(accountId, now);
            }
            fail(accountId, "인증 앱 코드나 복구 코드가 올바르지 않습니다.");
        }
        clearFailures(accountId);
    }

    private List<String> newRecoveryCodes() {
        var codes = new ArrayList<String>(RECOVERY_CODES);
        for (int index = 0; index < RECOVERY_CODES; index++) {
            var code = new StringBuilder(11);
            for (int position = 0; position < 10; position++) {
                if (position == 5) code.append('-');
                code.append(RECOVERY_ALPHABET.charAt(random.nextInt(RECOVERY_ALPHABET.length())));
            }
            codes.add(code.toString());
        }
        return List.copyOf(codes);
    }

    /** Accepts recovery codes typed with any case, spaces or a missing hyphen. */
    static String normalizeRecovery(String code) {
        String compact = code.toLowerCase(Locale.ROOT).replace("-", "").replace(" ", "");
        if (!compact.matches("[" + RECOVERY_ALPHABET + "]{10}")) {
            return null;
        }
        return compact.substring(0, 5) + "-" + compact.substring(5);
    }

    private static String hash(Long accountId, String recoveryCode) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest((accountId + ":" + recoveryCode).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required", impossible);
        }
    }

    private synchronized void checkFailures(Long accountId) {
        Failures current = failures.get(accountId);
        if (current != null && !clock.instant().isBefore(current.windowEndsAt)) {
            failures.remove(accountId);
            return;
        }
        if (current != null && current.count >= MAX_FAILURES) {
            throw error(HttpStatus.TOO_MANY_REQUESTS, "인증 시도 횟수를 초과했습니다. 나중에 다시 시도하세요.");
        }
    }

    private synchronized void fail(Long accountId, String message) {
        Instant now = clock.instant();
        Failures current = failures.computeIfAbsent(accountId, ignored -> new Failures(now.plus(FAILURE_WINDOW)));
        current.count++;
        if (current.count >= MAX_FAILURES) {
            throw error(HttpStatus.TOO_MANY_REQUESTS, "5회 잘못 입력했습니다. 나중에 다시 시도하세요.");
        }
        throw error(HttpStatus.BAD_REQUEST, message);
    }

    private synchronized void clearFailures(Long accountId) {
        failures.remove(accountId);
    }

    private static ResponseStatusException error(HttpStatus status, String message) {
        return new ResponseStatusException(status, message);
    }

    private static final class Failures {
        private final Instant windowEndsAt;
        private int count;

        private Failures(Instant windowEndsAt) {
            this.windowEndsAt = windowEndsAt;
        }
    }
}
