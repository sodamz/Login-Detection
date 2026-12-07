package com.example.login_detection.ml;

import com.example.login_detection.ml.MlTrainingEvaluation.Row;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Random;

/** Synthetic missing-device assumptions for the five-feature model. */
final class TrustedDeviceFeatureModel {
    enum Cohort {
        USUAL(5),
        SHORT_RELOGIN(5),
        NEW_BROWSER_SAME_IP(45),
        BENIGN_IP_SHIFT(15),
        PASSWORD_TYPOS(10),
        REPEATED_FAILURES(65),
        AMBIGUOUS_FAILURES(45),
        CONTEXT_MIMIC(50),
        COLD_NORMAL(100),
        COLD_SUSPICIOUS(100);

        final int missingPercent;

        Cohort(int missingPercent) {
            this.missingPercent = missingPercent;
        }
    }

    record DeviceCase(Row row, boolean trusted) {
        Row withDeviceFeature() {
            double[] features = row.vector();
            return new Row(row.id(), row.user(), row.scenario(), row.label(),
                    features == null ? null : vector(features, trusted));
        }
    }

    private TrustedDeviceFeatureModel() {
    }

    static IsolationForestModel fit(List<Row> normalTraining) {
        return MlTrainingEvaluation.fitTrainingRows(overlay(normalTraining, 2026120801L).stream()
                .map(DeviceCase::withDeviceFeature)
                .toList());
    }

    static double[] vector(double[] base, boolean trusted) {
        double[] features = Arrays.copyOf(base, base.length + 1);
        features[base.length] = trusted ? 0 : 1;
        return features;
    }

    static List<DeviceCase> overlay(List<Row> rows, long seed) {
        var cohorts = new EnumMap<Cohort, List<Row>>(Cohort.class);
        for (Row row : rows) {
            cohorts.computeIfAbsent(Cohort.valueOf(row.scenario()), key -> new ArrayList<>()).add(row);
        }

        var random = new Random(seed);
        var cases = new ArrayList<DeviceCase>(rows.size());
        for (var entry : cohorts.entrySet()) {
            List<Row> group = entry.getValue();
            Collections.shuffle(group, random);
            int missing = (int) Math.round(group.size() * entry.getKey().missingPercent / 100.0);
            for (int index = 0; index < group.size(); index++) {
                cases.add(new DeviceCase(group.get(index), index >= missing));
            }
        }
        return List.copyOf(cases);
    }
}
