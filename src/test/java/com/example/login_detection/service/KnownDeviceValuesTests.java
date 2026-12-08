package com.example.login_detection.service;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class KnownDeviceValuesTests {
    private static DeviceFingerprint at(String screen, String timeZone) {
        return new DeviceFingerprint("Chrome", "Windows", screen, timeZone, "ko-kr");
    }

    @Test
    void remembersEarlierVerifiedValuesUpToTheLimit() {
        var known = KnownDeviceValues.NONE
                .remember(at("1920x1080", "Asia/Seoul"), at("2560x1440", "Asia/Seoul"))
                .remember(at("2560x1440", "Asia/Seoul"), at("1366x768", "Europe/Paris"))
                .remember(at("1366x768", "Europe/Paris"), at("1440x900", "Asia/Seoul"));
        // Most recent first, the current baseline excluded, at most two kept.
        assertEquals(List.of("1366x768", "2560x1440"), known.screens());
        assertEquals(List.of("Europe/Paris"), known.timeZones());
        assertEquals(List.of(), known.languages());
        assertEquals(known, KnownDeviceValues.decode(known.encode()));
    }

    @Test
    void decodingDropsInvalidValuesAndEmptyListsEncodeToNull() {
        assertNull(KnownDeviceValues.NONE.encode());
        assertEquals(KnownDeviceValues.NONE, KnownDeviceValues.decode(null));
        assertEquals(KnownDeviceValues.NONE, KnownDeviceValues.decode("garbage"));
        var decoded = KnownDeviceValues.decode("1080x1920,bad|Asia/Seoul,a b|EN-us");
        assertEquals(List.of("1920x1080"), decoded.screens(), "sides are ordered, invalid entries dropped");
        assertEquals(List.of("Asia/Seoul"), decoded.timeZones());
        assertEquals(List.of("en-us"), decoded.languages());
    }

    @Test
    void knownValuesMatchButBrowserAndOsAreNeverRemembered() {
        var baseline = at("1920x1080", "Europe/Paris");
        var known = KnownDeviceValues.NONE.remember(at("2560x1440", "Asia/Seoul"), baseline);
        assertEquals(0, at("2560x1440", "Asia/Seoul").mismatchesFrom(baseline, known));
        assertEquals(2, at("1280x720", "America/New_York").mismatchesFrom(baseline, known));
        var otherBrowser = new DeviceFingerprint("Firefox", "Windows", "2560x1440", "Asia/Seoul", "ko-kr");
        assertEquals(1, otherBrowser.mismatchesFrom(baseline, known));
    }
}
