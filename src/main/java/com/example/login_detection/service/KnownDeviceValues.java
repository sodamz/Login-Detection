package com.example.login_detection.service;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.function.Function;

/**
 * Earlier verified values of the characteristics that change in ordinary use: screen (docking a laptop),
 * time zone (travel) and language. A trusted device keeps up to {@value #MAX_ALTERNATES} of each besides its most
 * recent value, so a member who switches between known setups is not asked for a code every time.
 * Values are only remembered after a second factor succeeded on the device, so an attacker cannot add one.
 * Browser and OS are not remembered: a different browser on the same device cookie is not ordinary use.
 */
public record KnownDeviceValues(List<String> screens, List<String> timeZones, List<String> languages) {
    static final int MAX_ALTERNATES = 2;
    public static final KnownDeviceValues NONE = new KnownDeviceValues(List.of(), List.of(), List.of());
    // DeviceFingerprint only accepts values without these characters, so they can separate the lists.
    private static final String LISTS = "|";
    private static final String VALUES = ",";

    public KnownDeviceValues {
        screens = List.copyOf(screens);
        timeZones = List.copyOf(timeZones);
        languages = List.copyOf(languages);
    }

    /** The alternates to keep once {@code current} replaces {@code previous} as the verified baseline. */
    public KnownDeviceValues remember(DeviceFingerprint previous, DeviceFingerprint current) {
        if (previous == null || current == null) {
            return this;
        }
        return new KnownDeviceValues(
                next(previous.screen(), current.screen(), screens),
                next(previous.timeZone(), current.timeZone(), timeZones),
                next(previous.language(), current.language(), languages)
        );
    }

    boolean knowsScreen(String value) {
        return value != null && screens.contains(value);
    }

    boolean knowsTimeZone(String value) {
        return value != null && timeZones.contains(value);
    }

    boolean knowsLanguage(String value) {
        return value != null && languages.contains(value);
    }

    public String encode() {
        if (screens.isEmpty() && timeZones.isEmpty() && languages.isEmpty()) {
            return null;
        }
        return String.join(VALUES, screens) + LISTS + String.join(VALUES, timeZones) + LISTS
                + String.join(VALUES, languages);
    }

    public static KnownDeviceValues decode(String encoded) {
        if (encoded == null || encoded.isBlank()) {
            return NONE;
        }
        String[] lists = encoded.split("\\|", -1);
        if (lists.length != 3) {
            return NONE;
        }
        return new KnownDeviceValues(
                parse(lists[0], DeviceFingerprint::screen),
                parse(lists[1], DeviceFingerprint::timeZone),
                parse(lists[2], DeviceFingerprint::language)
        );
    }

    private static List<String> next(String previous, String current, List<String> known) {
        var values = new LinkedHashSet<String>();
        if (previous != null) {
            values.add(previous);
        }
        values.addAll(known);
        values.remove(current);
        return values.stream().limit(MAX_ALTERNATES).toList();
    }

    /** Drops anything that is not a valid value, in case the column was edited by hand. */
    private static List<String> parse(String list, Function<String, String> normalize) {
        if (list.isEmpty()) {
            return List.of();
        }
        var values = new ArrayList<String>();
        for (String value : list.split(VALUES)) {
            String normalized = normalize.apply(value);
            if (normalized != null && !values.contains(normalized) && values.size() < MAX_ALTERNATES) {
                values.add(normalized);
            }
        }
        return values;
    }
}
