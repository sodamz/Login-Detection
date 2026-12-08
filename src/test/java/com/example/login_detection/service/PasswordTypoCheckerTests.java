package com.example.login_detection.service;

import com.example.login_detection.dto.LoginFeaturesResponse;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class PasswordTypoCheckerTests {
    private final RuleDetectionService rules = new RuleDetectionService(mock(LoginFeatureService.class));

    @Test
    void correctsCapsLockFirstLetterAndOneExtraTrailingCharacter() {
        assertEquals(Set.of("cORRECT-HORSE", "correct-horse", "Correct-hors"), PasswordTypoChecker.corrections("Correct-horse"));
        // Caps lock on: every letter's case is inverted.
        assertTrue(PasswordTypoChecker.corrections("cORRECT-HORSE").contains("Correct-horse"));
        // Corrections equal to the input are dropped, and a one-character input has no trailing correction.
        assertEquals(Set.of(), PasswordTypoChecker.corrections("1"));
        // The extra trailing character is removed by code point, so emoji are not split.
        assertTrue(PasswordTypoChecker.corrections("x😀").contains("x"));
    }

    @Test
    void unexplainedFailureOnTrustedDeviceRequiresStepUp() {
        var trusted = new LoginFeaturesResponse(1L, LocalDateTime.now(), 1, 30L, 10, true, false, false, true);
        assertEquals("ALLOW", rules.evaluate(trusted, 0, false, 0L).recommendedAction(), "typos only");
        var guessed = rules.evaluate(trusted, 0, false, 1L);
        assertEquals("REQUIRE_ADDITIONAL_AUTH", guessed.recommendedAction());
        assertEquals("rules-v5", guessed.ruleVersion());
        assertEquals(rules.evaluate(trusted, 0, false, 0L).riskScore(), guessed.riskScore(), "never adds risk score");
        // Without the typo check (older callers) the rule does not apply.
        assertEquals("ALLOW", rules.evaluate(trusted, 0, false, null).recommendedAction());
    }
}
