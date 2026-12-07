package com.example.login_detection.service;

import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.entity.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.server.ResponseStatusException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AccountVerificationServiceTests {
    private static final String CURRENT_EMAIL = "current@example.test";
    private static final String NEW_EMAIL = "verified-new@example.test";
    private static final String SESSION = "test-session";
    private static final String PASSWORD = "New-password-for-tests";

    private final AtomicReference<Instant> time = new AtomicReference<>(Instant.parse("2026-12-07T00:00:00Z"));
    private final AccountCredentialService credentials = mock(AccountCredentialService.class);
    private final List<Delivery> deliveries = new ArrayList<>();
    private AccountVerificationService verification;
    private AccountPrincipal current;

    @BeforeEach
    void initialize() {
        var clock = mock(Clock.class);
        when(clock.instant()).thenAnswer(invocation -> time.get());
        var mail = mock(EmailService.class);
        doAnswer(invocation -> deliveries.add(new Delivery(invocation.getArgument(0), invocation.getArgument(1))))
                .when(mail).sendAccountChangeCode(anyString(), anyString(), anyString());
        var encoder = new BCryptPasswordEncoder(4);
        var user = new User(CURRENT_EMAIL, "Test member", encoder.encode("Old-password-for-tests"));
        ReflectionTestUtils.setField(user, "id", 100L);
        current = new AccountPrincipal(user);
        when(credentials.prepareEmail(current, NEW_EMAIL)).thenReturn(NEW_EMAIL);
        verification = new AccountVerificationService(mail, credentials, encoder, clock);
    }

    @Test
    void passwordCodeIsBoundToSessionAndPurposeAndCanOnlyBeUsedOnce() {
        verification.sendPasswordCode(current, SESSION);
        String code = deliveries.getFirst().code();
        reject(HttpStatus.BAD_REQUEST, () -> verification.changePassword(current, "other-session", code, PASSWORD));
        reject(HttpStatus.BAD_REQUEST, () -> verification.changeEmail(current, SESSION, code));
        verify(credentials, never()).changePassword(current, PASSWORD);

        verification.changePassword(current, SESSION, code, PASSWORD);
        reject(HttpStatus.BAD_REQUEST, () -> verification.changePassword(current, SESSION, code, PASSWORD));
        verify(credentials).changePassword(current, PASSWORD);
    }

    @Test
    void emailChangeRequiresCurrentMailboxBeforeContactingTheBoundNewMailbox() {
        verification.sendCurrentEmailCode(current, SESSION, NEW_EMAIL);
        assertEquals(List.of(CURRENT_EMAIL), deliveries.stream().map(Delivery::recipient).toList());
        String oldCode = deliveries.getFirst().code();
        reject(HttpStatus.BAD_REQUEST, () -> verification.changeEmail(current, SESSION, oldCode));

        verification.verifyCurrentEmail(current, SESSION, oldCode);
        assertEquals(List.of(CURRENT_EMAIL, NEW_EMAIL), deliveries.stream().map(Delivery::recipient).toList());
        String newCode = deliveries.getLast().code();
        assertNotEquals(oldCode, newCode);
        reject(HttpStatus.BAD_REQUEST, () -> verification.verifyCurrentEmail(current, SESSION, oldCode));
        reject(HttpStatus.BAD_REQUEST, () -> verification.changeEmail(current, SESSION, oldCode));
        verify(credentials, never()).changeEmail(current, NEW_EMAIL);

        verification.changeEmail(current, SESSION, newCode);
        reject(HttpStatus.BAD_REQUEST, () -> verification.changeEmail(current, SESSION, newCode));
        verify(credentials).changeEmail(current, NEW_EMAIL);
    }

    @Test
    void resendReplacesCodeAndFiveMinuteLifetimeIsInclusiveOfExpiry() {
        verification.sendPasswordCode(current, SESSION);
        String oldCode = deliveries.getFirst().code();
        reject(HttpStatus.TOO_MANY_REQUESTS, () -> verification.sendPasswordCode(current, SESSION));
        time.updateAndGet(value -> value.plus(Duration.ofMinutes(1)));
        verification.sendPasswordCode(current, SESSION);
        String newCode = deliveries.getLast().code();
        assertNotEquals(oldCode, newCode);
        reject(HttpStatus.BAD_REQUEST, () -> verification.changePassword(current, SESSION, oldCode, PASSWORD));

        time.updateAndGet(value -> value.plus(Duration.ofMinutes(5)));
        reject(HttpStatus.BAD_REQUEST, () -> verification.changePassword(current, SESSION, newCode, PASSWORD));
        verify(credentials, never()).changePassword(current, PASSWORD);
    }

    @Test
    void failuresInvalidateCodeAndBlockNewRequestsDuringTheRateWindow() {
        verification.sendPasswordCode(current, SESSION);
        String validCode = deliveries.getFirst().code();
        String wrongCode = "000000".equals(validCode) ? "111111" : "000000";
        for (int i = 0; i < 4; i++) {
            reject(HttpStatus.BAD_REQUEST, () -> verification.changePassword(current, SESSION, wrongCode, PASSWORD));
        }
        reject(HttpStatus.TOO_MANY_REQUESTS, () -> verification.changePassword(current, SESSION, wrongCode, PASSWORD));
        reject(HttpStatus.BAD_REQUEST, () -> verification.changePassword(current, SESSION, validCode, PASSWORD));
        time.updateAndGet(value -> value.plus(Duration.ofMinutes(1)));
        reject(HttpStatus.TOO_MANY_REQUESTS, () -> verification.sendPasswordCode(current, SESSION));
        verify(credentials, never()).changePassword(current, PASSWORD);
    }

    private static void reject(HttpStatus status, Runnable operation) {
        var error = assertThrows(ResponseStatusException.class, operation::run);
        assertEquals(status, error.getStatusCode());
    }

    private record Delivery(String recipient, String code) {
    }
}
