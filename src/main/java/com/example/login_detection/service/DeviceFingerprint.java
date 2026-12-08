package com.example.login_detection.service;

import jakarta.servlet.http.HttpServletRequest;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Coarse browser characteristics compared against those recorded when a trusted device was registered.
 * A mismatch is not proof of an attack (time zones change when travelling, monitors change), so it only
 * triggers an emailed step-up code and is never an ML input or a reason to block.
 * Every attribute is client-supplied and can be spoofed; this check only catches replay from another browser
 * that does not copy them.
 */
public record DeviceFingerprint(String browser, String os, String screen, String timeZone, String language) {
    public static final String SCREEN_HEADER = "X-Device-Screen";
    public static final String TIME_ZONE_HEADER = "X-Device-Timezone";
    public static final String LANGUAGE_HEADER = "X-Device-Language";

    private static final Pattern SCREEN = Pattern.compile("(\\d{2,5})x(\\d{2,5})");
    private static final Pattern TIME_ZONE = Pattern.compile("[A-Za-z0-9_+\\-/]{1,64}");
    private static final Pattern LANGUAGE = Pattern.compile("[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8}){0,3}");

    public static DeviceFingerprint from(HttpServletRequest request) {
        String userAgent = request.getHeader("User-Agent");
        return new DeviceFingerprint(
                browserFamily(userAgent),
                operatingSystem(userAgent),
                screen(request.getHeader(SCREEN_HEADER)),
                timeZone(request.getHeader(TIME_ZONE_HEADER)),
                language(request.getHeader(LANGUAGE_HEADER))
        );
    }

    /**
     * Counts attributes that differ from the enrolled baseline. Attributes the baseline lacks are skipped;
     * an attribute the baseline has but this request omits counts as a mismatch.
     * Returns null when no baseline was recorded (devices registered before this check existed).
     */
    public Integer mismatchesFrom(DeviceFingerprint enrolled) {
        return mismatchesFrom(enrolled, KnownDeviceValues.NONE);
    }

    /** As above, but a screen, time zone or language verified earlier on this device also counts as a match. */
    public Integer mismatchesFrom(DeviceFingerprint enrolled, KnownDeviceValues known) {
        if (enrolled == null || enrolled.isEmpty()) {
            return null;
        }
        return differs(enrolled.browser, browser) + differs(enrolled.os, os)
                + (known.knowsScreen(screen) ? 0 : differs(enrolled.screen, screen))
                + (known.knowsTimeZone(timeZone) ? 0 : differs(enrolled.timeZone, timeZone))
                + (known.knowsLanguage(language) ? 0 : differs(enrolled.language, language));
    }

    public boolean isEmpty() {
        return browser == null && os == null && screen == null && timeZone == null && language == null;
    }

    private static int differs(String enrolled, String current) {
        return enrolled != null && !Objects.equals(enrolled, current) ? 1 : 0;
    }

    static String browserFamily(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) return null;
        if (userAgent.contains("Edg/") || userAgent.contains("EdgA/") || userAgent.contains("EdgiOS/")) return "Edge";
        if (userAgent.contains("OPR/") || userAgent.contains("Opera")) return "Opera";
        if (userAgent.contains("SamsungBrowser/")) return "Samsung Internet";
        if (userAgent.contains("Whale/")) return "Whale";
        if (userAgent.contains("Firefox/") || userAgent.contains("FxiOS/")) return "Firefox";
        if (userAgent.contains("Chrome/") || userAgent.contains("CriOS/")) return "Chrome";
        if (userAgent.contains("Safari/")) return "Safari";
        return "Other";
    }

    static String operatingSystem(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) return null;
        if (userAgent.contains("Windows")) return "Windows";
        if (userAgent.contains("Android")) return "Android";
        if (userAgent.contains("iPhone") || userAgent.contains("iPad") || userAgent.contains("iPod")) return "iOS";
        if (userAgent.contains("Mac OS X") || userAgent.contains("Macintosh")) return "macOS";
        if (userAgent.contains("CrOS")) return "ChromeOS";
        if (userAgent.contains("Linux")) return "Linux";
        return "Other";
    }

    /** Orders the sides so that rotating a phone or tablet is not a change. */
    static String screen(String value) {
        if (value == null) return null;
        var match = SCREEN.matcher(value.trim());
        if (!match.matches()) return null;
        int first = Integer.parseInt(match.group(1));
        int second = Integer.parseInt(match.group(2));
        return Math.max(first, second) + "x" + Math.min(first, second);
    }

    static String timeZone(String value) {
        return matching(value, TIME_ZONE, false);
    }

    static String language(String value) {
        return matching(value, LANGUAGE, true);
    }

    private static String matching(String value, Pattern pattern, boolean lowerCase) {
        if (value == null) return null;
        String trimmed = value.trim();
        if (!pattern.matcher(trimmed).matches()) return null;
        return lowerCase ? trimmed.toLowerCase(Locale.ROOT) : trimmed;
    }
}
