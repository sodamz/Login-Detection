package com.example.login_detection.service;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TotpCodesTests {
    // RFC 6238 appendix B, SHA-1 key "12345678901234567890"; apps show the last six of the eight digits.
    private static final byte[] RFC_KEY = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test
    void matchesRfc6238TestVectors() {
        assertEquals("287082", TotpCodes.code(RFC_KEY, TotpCodes.step(Instant.ofEpochSecond(59))));
        assertEquals("081804", TotpCodes.code(RFC_KEY, TotpCodes.step(Instant.ofEpochSecond(1111111109))));
        assertEquals("050471", TotpCodes.code(RFC_KEY, TotpCodes.step(Instant.ofEpochSecond(1111111111))));
        assertEquals("005924", TotpCodes.code(RFC_KEY, TotpCodes.step(Instant.ofEpochSecond(1234567890))));
        assertEquals("279037", TotpCodes.code(RFC_KEY, TotpCodes.step(Instant.ofEpochSecond(2000000000))));
        assertEquals("353130", TotpCodes.code(RFC_KEY, TotpCodes.step(Instant.ofEpochSecond(20000000000L))));
    }

    @Test
    void base32RoundTripsAndMatchesTheRfcAlphabet() {
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", TotpCodes.base32(RFC_KEY));
        assertArrayEquals(RFC_KEY, TotpCodes.decodeBase32("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"));
        String secret = TotpCodes.newSecret(new SecureRandom());
        assertEquals(32, secret.length());
        assertEquals(20, TotpCodes.decodeBase32(secret).length);
    }

    @Test
    void acceptsAdjacentStepsForClockDriftButRefusesReplay() {
        String secret = TotpCodes.base32(RFC_KEY);
        Instant now = Instant.ofEpochSecond(1234567890);
        long step = TotpCodes.step(now);
        assertEquals(step, TotpCodes.match(secret, TotpCodes.code(RFC_KEY, step), now, Long.MIN_VALUE));
        assertEquals(step - 1, TotpCodes.match(secret, TotpCodes.code(RFC_KEY, step - 1), now, Long.MIN_VALUE));
        assertEquals(step + 1, TotpCodes.match(secret, TotpCodes.code(RFC_KEY, step + 1), now, Long.MIN_VALUE));
        assertEquals(-1, TotpCodes.match(secret, TotpCodes.code(RFC_KEY, step + 2), now, Long.MIN_VALUE));
        // Once a step has been used, it and any earlier step are refused.
        assertEquals(-1, TotpCodes.match(secret, TotpCodes.code(RFC_KEY, step), now, step));
        assertEquals(step + 1, TotpCodes.match(secret, TotpCodes.code(RFC_KEY, step + 1), now, step));
        assertEquals(-1, TotpCodes.match(secret, "12345", now, Long.MIN_VALUE));
        assertEquals(-1, TotpCodes.match(secret, null, now, Long.MIN_VALUE));
    }

    @Test
    void buildsAnOtpauthUriAuthenticatorAppsImport() {
        String uri = TotpCodes.uri("Login Detection", "a+b@example.test", "ABC");
        assertTrue(uri.startsWith("otpauth://totp/Login%20Detection:a%2Bb%40example.test?secret=ABC&issuer=Login%20Detection"));
        assertTrue(uri.endsWith("&digits=6&period=30"));
    }

    @Test
    void normalizesRecoveryCodesAsTyped() {
        assertEquals("abcde-fghjk", TotpService.normalizeRecovery("ABCDE FGHJK"));
        assertEquals("abcde-fghjk", TotpService.normalizeRecovery("abcdefghjk"));
        assertNull(TotpService.normalizeRecovery("abcde-fghj"));
        assertNull(TotpService.normalizeRecovery("abcde-fghj1"));
    }
}
