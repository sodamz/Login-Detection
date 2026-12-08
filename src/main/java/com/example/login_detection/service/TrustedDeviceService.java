package com.example.login_detection.service;

import com.example.login_detection.entity.TrustedDevice;
import com.example.login_detection.repository.TrustedDeviceRepository;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.regex.Pattern;

@Service
public class TrustedDeviceService {
    private static final Logger log = LoggerFactory.getLogger(TrustedDeviceService.class);
    private static final String COOKIE_NAME = "TRUSTED_DEVICE";
    private static final Duration LIFETIME = Duration.ofDays(30);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern TOKEN_FORMAT = Pattern.compile("[A-Za-z0-9_-]{43}");

    private final TrustedDeviceRepository repository;
    private final TransactionTemplate registrationTransaction;
    private final boolean requireSecureCookie;

    public TrustedDeviceService(
            TrustedDeviceRepository repository,
            PlatformTransactionManager transactionManager,
            @Value("${login.trusted-device.secure-cookie:false}") boolean requireSecureCookie
    ) {
        this.repository = repository;
        this.registrationTransaction = new TransactionTemplate(transactionManager);
        this.registrationTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.requireSecureCookie = requireSecureCookie;
    }

    public boolean isTrusted(String email, HttpServletRequest request) {
        return findTrustedDeviceId(email, request) != null;
    }

    public Long findTrustedDeviceId(String email, HttpServletRequest request) {
        var device = findTrustedDevice(email, request, Instant.now());
        return device == null ? null : device.id();
    }

    TrustedDeviceSnapshot findTrustedDevice(String email, HttpServletRequest request, Instant attemptedAt) {
        if (!canUseDeviceCookie(request)) {
            return null;
        }
        String token = readToken(request);
        if (token == null) {
            return null;
        }
        try {
            var device = repository.findActiveDevice(normalizeEmail(email), digest(token), attemptedAt).orElse(null);
            if (device == null) {
                return null;
            }
            Instant enrolledAt = device.getEnrolledAt();
            Instant lastMfaAt = device.getLastLoginEmailMfaAt();
            Long enrollmentAge = ageAt(enrolledAt, attemptedAt);
            Long lastMfaAge = enrolledAt != null && lastMfaAt != null && lastMfaAt.isBefore(enrolledAt)
                    ? null : ageAt(lastMfaAt, attemptedAt);
            var enrolled = new DeviceFingerprint(device.getFingerprintBrowser(), device.getFingerprintOs(),
                    device.getFingerprintScreen(), device.getFingerprintTimeZone(), device.getFingerprintLanguage());
            Integer mismatches = DeviceFingerprint.from(request)
                    .mismatchesFrom(enrolled, KnownDeviceValues.decode(device.getFingerprintKnownValues()));
            return new TrustedDeviceSnapshot(device.getId(), enrollmentAge, lastMfaAge, mismatches);
        } catch (DataAccessException | TransactionException failure) {
            log.warn("기기 신뢰 상태를 확인할 수 없습니다.");
            return null;
        }
    }

    /** Registers this browser after its login has completed email verification. */
    public Long trust(String email, HttpServletRequest request, HttpServletResponse response) {
        if (!canUseDeviceCookie(request)) {
            return null;
        }

        byte[] secret = new byte[32];
        RANDOM.nextBytes(secret);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        String normalizedEmail = normalizeEmail(email);
        String previous = readToken(request);
        String newDigest = digest(token);
        Instant verifiedAt = Instant.now().truncatedTo(ChronoUnit.MICROS);
        DeviceFingerprint fingerprint = DeviceFingerprint.from(request);

        Long deviceId;
        try {
            deviceId = registrationTransaction.execute(status -> {
                Instant now = Instant.now();
                Instant expiry = now.plus(LIFETIME);
                repository.deleteExpired(now);
                if (previous != null) {
                    var current = repository.findByEmailAndTokenDigestAndExpiresAtAfter(
                            normalizedEmail, digest(previous), now
                    );
                    if (current.isPresent()) {
                        var device = current.get();
                        device.renew(newDigest, expiry, verifiedAt, fingerprint);
                        return device.getId();
                    }
                }
                return repository.save(new TrustedDevice(normalizedEmail, newDigest, expiry, verifiedAt, fingerprint)).getId();
            });
        } catch (DataAccessException | TransactionException failure) {
            log.warn("기기 신뢰 정보를 저장할 수 없습니다.");
            return null;
        }
        if (deviceId == null) {
            return null;
        }

        var cookie = ResponseCookie.from(COOKIE_NAME, token)
                .httpOnly(true)
                .secure(request.isSecure())
                .sameSite("Lax")
                .path(request.getContextPath() + "/api/auth")
                .maxAge(LIFETIME)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
        return deviceId;
    }

    private boolean canUseDeviceCookie(HttpServletRequest request) {
        String host = request.getServerName();
        return request.isSecure()
                || (!requireSecureCookie
                    && ("localhost".equalsIgnoreCase(host) || "[::1]".equals(host) || isLoopback(host))
                    && isLoopback(request.getLocalAddr())
                    && isLoopback(request.getRemoteAddr()));
    }

    private static boolean isLoopback(String address) {
        return "127.0.0.1".equals(address) || "::1".equals(address) || "0:0:0:0:0:0:0:1".equals(address);
    }

    private static String readToken(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        String token = null;
        for (Cookie cookie : cookies) {
            if (!COOKIE_NAME.equals(cookie.getName())) {
                continue;
            }
            String value = cookie.getValue();
            if (token != null || value == null || !TOKEN_FORMAT.matcher(value).matches()) {
                return null;
            }
            token = value;
        }
        return token;
    }

    private static String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private static Long ageAt(Instant timestamp, Instant attemptedAt) {
        return timestamp == null || timestamp.isAfter(attemptedAt)
                ? null : Duration.between(timestamp, attemptedAt).getSeconds();
    }

    private static String digest(String token) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required", impossible);
        }
    }

    /** fingerprintMismatches is null when the device has no recorded baseline. */
    record TrustedDeviceSnapshot(
            Long id, Long enrollmentAgeSeconds, Long lastMfaAgeSeconds, Integer fingerprintMismatches
    ) {
    }
}
