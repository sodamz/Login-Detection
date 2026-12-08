package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Locale;
import java.util.Optional;

/**
 * V10: logistic risk model trained on the public RBA login data set (see {@link MlRbaEvaluation}) instead of
 * synthetic logins. Its training rows, the earlier part of the data set by time, ship as ml/rba-v1/train.csv
 * (label, then {@link #WIDTH} features) and are refitted at startup like the other models.
 *
 * The features are those the data set and the web service both have, computed by {@link #vector} for both:
 * failures in 10 minutes, log interval since the previous attempt, new IP, new user agent, untrusted device,
 * hour-of-day and device frequency over the last 30 days (0 when unavailable, with a flag), failures of other
 * accounts from the same IP, a new country, and the amount of confirmed history.
 */
public final class RbaLoginRiskModel {
    public static final int WIDTH = 11;

    private final LabeledLoginRiskModel model;

    private RbaLoginRiskModel(LabeledLoginRiskModel model) {
        this.model = model;
    }

    public static RbaLoginRiskModel fit(double[][] rows, int[] labels) {
        for (double[] row : rows) {
            if (row == null || row.length != WIDTH) throw new IllegalArgumentException("Expected " + WIDTH + " features");
        }
        return new RbaLoginRiskModel(LabeledLoginRiskModel.fit(rows, labels));
    }

    public double score(double[] row) {
        return model.score(row);
    }

    /**
     * The model's features, or empty when the login lacks confirmed history, a previous attempt or a device verdict.
     * newCountry is false when the location is unknown, as for the network step-up.
     */
    public static Optional<double[]> vector(LoginFeaturesResponse features, long otherAccountsFailedSameIp,
                                            boolean newCountry) {
        if (otherAccountsFailedSameIp < 0) throw new IllegalArgumentException("Other-account count cannot be negative");
        Boolean trusted = features.trustedDevice();
        var base = LoginFeatureVector.from(features);
        if (base.isEmpty() || trusted == null) return Optional.empty();
        var behavior = features.behavior();
        Double hour = behavior == null ? null : behavior.hourFrequency();
        Double device = behavior == null ? null : behavior.deviceFrequency();
        boolean missing = hour == null || device == null;
        long history = features.verifiedHistoryCount();
        double[] b = base.get();
        return Optional.of(new double[] {
                b[0], b[1], b[2], b[3], trusted ? 0 : 1,
                missing ? 0 : hour, missing || !trusted ? 0 : device,
                missing ? 1 : 0,
                otherAccountsFailedSameIp / (otherAccountsFailedSameIp + 3.0),
                newCountry ? 1 : 0,
                history / (history + 5.0)
        });
    }

    /** One training row per line: label (0 or 1), then the features. */
    public static String csvRow(int label, double[] row) {
        var line = new StringBuilder().append(label);
        for (double value : row) line.append(',').append(String.format(Locale.ROOT, "%.6g", value));
        return line.toString();
    }

    public static RbaLoginRiskModel fitCsv(InputStream input) throws IOException {
        var rows = new ArrayList<double[]>();
        var labels = new ArrayList<Integer>();
        for (String line : new String(input.readAllBytes(), StandardCharsets.UTF_8).split("\n")) {
            if (line.isBlank() || line.startsWith("label")) continue;
            String[] parts = line.trim().split(",");
            if (parts.length != WIDTH + 1) throw new IllegalArgumentException("Bad training row: " + line);
            labels.add(Integer.parseInt(parts[0]));
            double[] row = new double[WIDTH];
            for (int i = 0; i < WIDTH; i++) row[i] = Double.parseDouble(parts[i + 1]);
            rows.add(row);
        }
        return fit(rows.toArray(double[][]::new), labels.stream().mapToInt(Integer::intValue).toArray());
    }
}
