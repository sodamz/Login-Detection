package com.example.login_detection.service;

import com.example.login_detection.dto.LoginFeaturesResponse;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class YoungAccountPolicyTests {
    private final YoungAccountPolicy policy = new YoungAccountPolicy(true);
    private final RuleDetectionService rules = new RuleDetectionService(mock(LoginFeatureService.class));

    private static LoginFeaturesResponse login(long confirmed, boolean newIp) {
        return new LoginFeaturesResponse(1L, LocalDateTime.of(2026, 12, 8, 9, 0), 0, 3600L, confirmed, confirmed > 0,
                newIp, false, true);
    }

    @Test
    void onlyANewIpOnAYoungAccountCounts() {
        assertTrue(policy.newIpOnYoungAccount(login(1, true)));
        assertTrue(policy.newIpOnYoungAccount(login(YoungAccountPolicy.CONFIRMED_LOGINS - 1, true)));
        assertFalse(policy.newIpOnYoungAccount(login(YoungAccountPolicy.CONFIRMED_LOGINS, true)));
        assertFalse(policy.newIpOnYoungAccount(login(3, false)));
        assertNull(new YoungAccountPolicy(false).newIpOnYoungAccount(login(1, true)), "switched off");
    }

    @Test
    void stepsUpAnOtherwiseAllowedLoginWithoutChangingTheScore() {
        var allowed = rules.evaluate(login(3, true), 0, false, 0L, null, null, null, false);
        assertEquals("ALLOW", allowed.recommendedAction());
        var young = rules.evaluate(login(3, true), 0, false, 0L, null, null, null, true);
        assertEquals("REQUIRE_ADDITIONAL_AUTH", young.recommendedAction());
        assertEquals(allowed.riskScore(), young.riskScore());
        assertEquals("rules-v9", young.ruleVersion());
        assertTrue(young.reasons().stream().anyMatch(reason -> reason.contains("신규 계정 보호 기간")));
    }
}
