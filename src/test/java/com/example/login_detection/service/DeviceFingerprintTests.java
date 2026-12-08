package com.example.login_detection.service;

import com.example.login_detection.dto.LoginFeaturesResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class DeviceFingerprintTests {
    private static final String CHROME_WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    private static final String EDGE_WINDOWS = CHROME_WINDOWS + " Edg/131.0.0.0";
    private static final String SAFARI_IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) "
            + "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";

    private final RuleDetectionService rules = new RuleDetectionService(mock(LoginFeatureService.class));

    @Test
    void readsAndNormalizesRequestCharacteristics() {
        var fingerprint = DeviceFingerprint.from(request(SAFARI_IPHONE, "390x844", "Asia/Seoul", "ko-KR"));
        assertEquals(new DeviceFingerprint("Safari", "iOS", "844x390", "Asia/Seoul", "ko-kr"), fingerprint);
    }

    @Test
    void distinguishesBrowsersSharingAChromeToken() {
        assertEquals("Chrome", DeviceFingerprint.browserFamily(CHROME_WINDOWS));
        assertEquals("Edge", DeviceFingerprint.browserFamily(EDGE_WINDOWS));
        assertEquals("Windows", DeviceFingerprint.operatingSystem(EDGE_WINDOWS));
    }

    @Test
    void ignoresMalformedHeaders() {
        var fingerprint = DeviceFingerprint.from(request(CHROME_WINDOWS, "big", "Asia/Seoul; drop", "<script>"));
        assertNull(fingerprint.screen());
        assertNull(fingerprint.timeZone());
        assertNull(fingerprint.language());
    }

    @Test
    void countsChangedAndMissingAttributes() {
        var enrolled = DeviceFingerprint.from(request(CHROME_WINDOWS, "1920x1080", "Asia/Seoul", "ko-KR"));
        assertEquals(0, DeviceFingerprint.from(request(CHROME_WINDOWS, "1080x1920", "Asia/Seoul", "ko-KR"))
                .mismatchesFrom(enrolled));
        assertEquals(1, DeviceFingerprint.from(request(CHROME_WINDOWS, "1920x1080", "Europe/Paris", "ko-KR"))
                .mismatchesFrom(enrolled));
        assertEquals(2, DeviceFingerprint.from(request(SAFARI_IPHONE, "1920x1080", "Asia/Seoul", "ko-KR"))
                .mismatchesFrom(enrolled));
        // Omitting headers the device sent at registration does not hide a different browser.
        assertEquals(3, DeviceFingerprint.from(request(CHROME_WINDOWS, null, null, null)).mismatchesFrom(enrolled));
    }

    @Test
    void devicesWithoutBaselineAreNotCompared() {
        var current = DeviceFingerprint.from(request(CHROME_WINDOWS, "1920x1080", "Asia/Seoul", "ko-KR"));
        assertNull(current.mismatchesFrom(null));
        assertNull(current.mismatchesFrom(new DeviceFingerprint(null, null, null, null, null)));
    }

    @Test
    void mismatchOnTrustedDeviceTurnsAllowIntoEmailStepUp() {
        var allowed = rules.evaluate(trustedFeatures(), 0);
        assertEquals("ALLOW", allowed.recommendedAction());
        assertEquals("rules-v3", allowed.ruleVersion());

        var changed = rules.evaluate(trustedFeatures(), 2);
        assertEquals("REQUIRE_ADDITIONAL_AUTH", changed.recommendedAction());
        assertEquals("SUSPICIOUS", changed.riskLevel());
        assertEquals(allowed.riskScore(), changed.riskScore());
        assertTrue(changed.reasons().stream().anyMatch(reason -> reason.contains("2개 다릅니다")));

        var legacy = rules.evaluate(trustedFeatures(), null);
        assertEquals("ALLOW", legacy.recommendedAction());
        assertEquals("rules-v2", legacy.ruleVersion());
    }

    @Test
    void mismatchNeverEscalatesBeyondStepUp() {
        var risky = new LoginFeaturesResponse(1L, LocalDateTime.now(), 6, 30L, 10, true, true, true, true);
        assertEquals("RESTRICT_ACCESS", rules.evaluate(risky, 3).recommendedAction());
        assertEquals(rules.evaluate(risky, 0).riskScore(), rules.evaluate(risky, 3).riskScore());
    }

    private static LoginFeaturesResponse trustedFeatures() {
        return new LoginFeaturesResponse(1L, LocalDateTime.now(), 0, 86_400L, 10, true, false, false, true);
    }

    private static MockHttpServletRequest request(String userAgent, String screen, String zone, String language) {
        var request = new MockHttpServletRequest();
        request.addHeader("User-Agent", userAgent);
        if (screen != null) request.addHeader(DeviceFingerprint.SCREEN_HEADER, screen);
        if (zone != null) request.addHeader(DeviceFingerprint.TIME_ZONE_HEADER, zone);
        if (language != null) request.addHeader(DeviceFingerprint.LANGUAGE_HEADER, language);
        return request;
    }
}
