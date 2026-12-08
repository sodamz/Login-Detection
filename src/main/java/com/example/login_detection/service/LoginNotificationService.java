package com.example.login_detection.service;

import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.repository.LoginAttemptRepository;
import com.example.login_detection.repository.TrustedDeviceRepository;
import com.example.login_detection.repository.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Emails the account owner about allowed logins the behaviour model finds unusual, with a one-time
 * "this wasn't me" link. Using the link signs out every session and forgets every trusted device, so the
 * next login from the attacker's device needs a second factor again.
 */
@Service
public class LoginNotificationService {
    static final Duration LINK_LIFETIME = Duration.ofDays(7);
    private static final ZoneId SEOUL = ZoneId.of("Asia/Seoul");
    private static final DateTimeFormatter WHEN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm '(KST)'");
    private static final Logger log = LoggerFactory.getLogger(LoginNotificationService.class);

    private final LoginAttemptRepository loginAttemptRepository;
    private final UserRepository userRepository;
    private final TrustedDeviceRepository trustedDeviceRepository;
    private final EmailService emailService;
    private final TransactionTemplate transactions;
    private final String baseUrl;
    private final SecureRandom random = new SecureRandom();

    public LoginNotificationService(
            LoginAttemptRepository loginAttemptRepository,
            UserRepository userRepository,
            TrustedDeviceRepository trustedDeviceRepository,
            EmailService emailService,
            TransactionTemplate transactions,
            @Value("${login.public-base-url:http://localhost:8080}") String baseUrl
    ) {
        this.loginAttemptRepository = loginAttemptRepository;
        this.userRepository = userRepository;
        this.trustedDeviceRepository = trustedDeviceRepository;
        this.emailService = emailService;
        this.transactions = transactions;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl : baseUrl + "/";
    }

    /** Never fails the login: a notice that cannot be stored or sent is only logged. */
    public void notifyOwner(String accountEmail, Long attemptId, HttpServletRequest request) {
        String email = accountEmail.trim().toLowerCase(java.util.Locale.ROOT);
        try {
            var link = issueReportLink(attemptId, email);
            if (link == null) {
                return;
            }
            emailService.sendNewLoginNotice(email, link.attempt().getAttemptedAt().format(WHEN),
                    link.attempt().getIpAddress(), device(request), link.url());
        } catch (RuntimeException exception) {
            log.warn("새 로그인 알림을 보내지 못했습니다. attemptId={}, 예외 유형={}",
                    attemptId, exception.getClass().getSimpleName());
        }
    }

    /**
     * Tells the owner that a security setting changed in the session of login {@code attemptId}, with a
     * "this wasn't me" link for that login. {@code recipient} is the address to warn, e.g. the old address after an
     * email change. Never fails the change itself.
     */
    public void notifySecurityChange(String recipient, Long attemptId, String change, HttpServletRequest request) {
        try {
            var link = attemptId == null ? null : issueReportLink(attemptId, null);
            emailService.sendSecurityChangeNotice(recipient, change, LocalDateTime.now(SEOUL).format(WHEN),
                    device(request), link == null ? null : link.url());
        } catch (RuntimeException exception) {
            log.warn("보안 변경 알림을 보내지 못했습니다. attemptId={}, 예외 유형={}",
                    attemptId, exception.getClass().getSimpleName());
        }
    }

    private record ReportLink(LoginAttempt attempt, String url) {
    }

    /** Stores a new one-time token on the login (replacing an earlier one) and returns its link. */
    private ReportLink issueReportLink(Long attemptId, String email) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        var attempt = transactions.execute(status -> (email == null
                ? loginAttemptRepository.findById(attemptId)
                : loginAttemptRepository.findByIdAndEmail(attemptId, email))
                .map(found -> {
                    found.issueReportToken(hash(token));
                    return found;
                })
                .orElse(null));
        return attempt == null ? null : new ReportLink(attempt, baseUrl + "?report=" + token);
    }

    private static String device(HttpServletRequest request) {
        var fingerprint = DeviceFingerprint.from(request);
        return Objects.requireNonNullElse(fingerprint.browser(), "알 수 없는 브라우저")
                + " / " + Objects.requireNonNullElse(fingerprint.os(), "알 수 없는 OS");
    }

    /** Returns false when the link is unknown, expired or already used. */
    public boolean report(String token) {
        if (token == null || token.isBlank() || token.length() > 100) {
            return false;
        }
        LocalDateTime now = LocalDateTime.now(SEOUL);
        return Boolean.TRUE.equals(transactions.execute(status -> {
            var attempt = loginAttemptRepository.findByReportTokenHash(hash(token)).orElse(null);
            if (attempt == null || attempt.getReportedAt() != null
                    || attempt.getAttemptedAt().plus(LINK_LIFETIME).isBefore(now)) {
                return false;
            }
            var user = userRepository.findByEmail(attempt.getEmail()).orElse(null);
            if (user == null) {
                return false;
            }
            attempt.markReported(now);
            user.endAllSessions();
            trustedDeviceRepository.deleteAllByEmail(attempt.getEmail());
            log.warn("사용자가 본인 로그인이 아니라고 신고했습니다. attemptId={}", attempt.getId());
            return true;
        }));
    }

    static String hash(String token) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }
}
