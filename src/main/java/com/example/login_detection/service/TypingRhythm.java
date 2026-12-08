package com.example.login_detection.service;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * Password typing rhythm, without the keys.
 *
 * The browser sends only times in milliseconds: how long each key of the password was held (dwell) and the gap from
 * releasing one key to pressing the next (flight), in order. No key names or codes. The server keeps the sample only
 * when its key count matches the password's length (so autofill, pasting or corrections give no sample), then
 * resamples dwell and flight to {@value #POINTS} points each. The stored 16 numbers no longer reveal the length.
 *
 * Comparison is the scaled Manhattan distance (Araújo et al. 2005; the strongest simple detector in Killourhy and
 * Maxion 2009): the mean over features of |x - mean| / mean absolute deviation of the account's own samples.
 */
public final class TypingRhythm {
    public static final int POINTS = 8;
    static final int MAX_KEYS = 128;
    static final int MAX_MS = 3000;
    /** Keeps one unusually steady feature from dominating: deviations below this many ms are not scaled up. */
    static final double MIN_SPREAD_MS = 10;

    private TypingRhythm() {
    }

    /**
     * Parses "d1,d2,...;f1,f2,..." (n dwell times, n-1 flight times) for a password of passwordLength characters.
     * Returns the 2 x POINTS features, or null when the sample is missing, malformed or does not match the length.
     */
    public static double[] features(String raw, int passwordLength) {
        if (raw == null || raw.isBlank() || passwordLength < 2 || passwordLength > MAX_KEYS) return null;
        String[] parts = raw.split(";", -1);
        if (parts.length != 2) return null;
        double[] dwell = numbers(parts[0], false), flight = numbers(parts[1], true);
        if (dwell == null || flight == null || dwell.length != passwordLength || flight.length != passwordLength - 1) {
            return null;
        }
        double[] features = new double[2 * POINTS];
        System.arraycopy(resample(dwell), 0, features, 0, POINTS);
        System.arraycopy(resample(flight), 0, features, POINTS, POINTS);
        return features;
    }

    /**
     * With unknownAllowed, "x" marks a gap the browser could not measure (around a corrected typo); it is filled
     * with the median of the measured gaps. At least half must be measured.
     */
    private static double[] numbers(String list, boolean unknownAllowed) {
        if (list.isBlank()) return null;
        String[] cells = list.split(",", -1);
        if (cells.length > MAX_KEYS) return null;
        double[] values = new double[cells.length];
        var measured = new java.util.ArrayList<Double>();
        for (int i = 0; i < cells.length; i++) {
            String cell = cells[i].trim();
            if (unknownAllowed && cell.equals("x")) {
                values[i] = Double.NaN;
                continue;
            }
            try {
                int value = Integer.parseInt(cell);
                // Flights can be negative when the next key goes down before the previous one is released.
                if (value < -MAX_MS || value > MAX_MS) return null;
                values[i] = value;
                measured.add((double) value);
            } catch (NumberFormatException exception) {
                return null;
            }
        }
        if (measured.size() * 2 < cells.length) return null;
        if (measured.size() < cells.length) {
            double median = measured.stream().sorted().skip((measured.size() - 1) / 2)
                    .limit(2 - measured.size() % 2).mapToDouble(Double::doubleValue).average().orElseThrow();
            for (int i = 0; i < values.length; i++) if (Double.isNaN(values[i])) values[i] = median;
        }
        return values;
    }

    /** Linear interpolation of the sequence onto POINTS evenly spaced positions. */
    static double[] resample(double[] values) {
        double[] out = new double[POINTS];
        if (values.length == 1) {
            Arrays.fill(out, values[0]);
            return out;
        }
        for (int i = 0; i < POINTS; i++) {
            double position = (double) i * (values.length - 1) / (POINTS - 1);
            int low = (int) Math.floor(position);
            int high = Math.min(low + 1, values.length - 1);
            double weight = position - low;
            out[i] = values[low] * (1 - weight) + values[high] * weight;
        }
        return out;
    }

    /** Scaled Manhattan distance of sample from the account's samples; 0 is the account's average rhythm. */
    public static double distance(double[] sample, List<double[]> history) {
        double total = 0;
        for (int f = 0; f < sample.length; f++) {
            final int feature = f;
            double mean = history.stream().mapToDouble(h -> h[feature]).average().orElseThrow();
            double spread = history.stream().mapToDouble(h -> Math.abs(h[feature] - mean)).average().orElseThrow();
            total += Math.abs(sample[f] - mean) / Math.max(spread, MIN_SPREAD_MS);
        }
        return total / sample.length;
    }

    public static String encode(double[] features) {
        return Arrays.stream(features).mapToObj(value -> String.valueOf(Math.round(value)))
                .collect(Collectors.joining(","));
    }

    public static double[] decode(String stored) {
        if (stored == null || stored.isBlank()) return null;
        String[] cells = stored.split(",");
        if (cells.length != 2 * POINTS) return null;
        return Arrays.stream(cells).mapToDouble(Double::parseDouble).toArray();
    }

    static String format(double value) {
        return String.format(Locale.ROOT, "%.2f", value);
    }
}
