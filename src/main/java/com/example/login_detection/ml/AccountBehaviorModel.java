package com.example.login_detection.ml;

import com.example.login_detection.ml.MlTrainingEvaluation.Row;
import com.example.login_detection.ml.TrustedDeviceFeatureModel.Cohort;
import com.example.login_detection.ml.TrustedDeviceFeatureModel.DeviceCase;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

/** Seven-feature candidate trained on explicitly simulated account history. */
final class AccountBehaviorModel {
    private static final int MIN_SIMULATED_HISTORY = 5;
    private static final int MAX_SIMULATED_HISTORY = 40;

    enum Behavior {
        ORDINARY,
        SCHEDULE_CHANGE,
        DEVICE_CHANGE,
        SCHEDULE_AND_DEVICE_CHANGE,
        MIMIC_SHIFTED,
        MIMIC_ALIGNED,
        UNAVAILABLE
    }

    record Example(DeviceCase device, Behavior behavior, double hourFrequency, double deviceFrequency) {
        Row withBehaviorFeatures() {
            Row row = device.row();
            return new Row(row.id(), row.user(), row.scenario(), row.label(), row.vector() == null
                    ? null : vector(row.vector(), device.trusted(), hourFrequency, deviceFrequency));
        }
    }

    private AccountBehaviorModel() {
    }

    static IsolationForestModel fit(List<Row> normalTraining) {
        return MlTrainingEvaluation.fitTrainingRows(
                overlay(TrustedDeviceFeatureModel.overlay(normalTraining, 2026120801L), 2026120901L)
                        .stream().map(Example::withBehaviorFeatures).toList());
    }

    static double[] vector(double[] base, boolean trusted, double hourFrequency, double deviceFrequency) {
        requireFrequency(hourFrequency);
        requireFrequency(deviceFrequency);
        double[] device = TrustedDeviceFeatureModel.vector(base, trusted);
        double[] features = Arrays.copyOf(device, device.length + 2);
        features[device.length] = hourFrequency;
        features[device.length + 1] = deviceFrequency;
        return features;
    }

    private static void requireFrequency(double frequency) {
        if (!Double.isFinite(frequency) || frequency < 0 || frequency > 1) {
            throw new IllegalArgumentException("Expected a finite frequency from 0 to 1");
        }
    }

    static List<Example> overlay(List<DeviceCase> cases, long seed) {
        var assignmentRandom = new Random(seed);
        var frequencyRandom = new Random(seed + 1);
        var shiftedMimicIds = new HashSet<String>();
        markShiftedMimics(cases, assignmentRandom, false, shiftedMimicIds);
        markShiftedMimics(cases, assignmentRandom, true, shiftedMimicIds);
        var examples = new ArrayList<Example>(cases.size());
        for (DeviceCase device : cases) {
            examples.add(sample(device, shiftedMimicIds.contains(device.row().id()), frequencyRandom));
        }
        return List.copyOf(examples);
    }

    private static void markShiftedMimics(
            List<DeviceCase> cases, Random random, boolean trusted, Set<String> shifted
    ) {
        var group = new ArrayList<>(cases.stream()
                .filter(device -> device.trusted() == trusted
                        && Cohort.CONTEXT_MIMIC.name().equals(device.row().scenario()))
                .map(device -> device.row().id())
                .toList());
        Collections.shuffle(group, random);
        shifted.addAll(group.subList(0, group.size() / 2));
    }

    private static Example sample(DeviceCase device, boolean shifted, Random random) {
        if (device.row().vector() == null) {
            return new Example(device, Behavior.UNAVAILABLE, Double.NaN, Double.NaN);
        }

        Cohort cohort = Cohort.valueOf(device.row().scenario());
        int history = MIN_SIMULATED_HISTORY + random.nextInt(MAX_SIMULATED_HISTORY - MIN_SIMULATED_HISTORY + 1);
        if (shifted) {
            // The probe explicitly plants atypical behavior with overlap, not a unique label-only value.
            return new Example(device, Behavior.MIMIC_SHIFTED,
                    frequency(random, history, draw(random, .01, .22)),
                    deviceFrequency(device, random, history, draw(random, 0, .25)));
        }

        boolean scheduleChange = random.nextDouble() < .12;
        double deviceChangeRate = switch (cohort) {
            case NEW_BROWSER_SAME_IP -> .65;
            case BENIGN_IP_SHIFT -> .23;
            default -> .08;
        };
        boolean deviceChange = random.nextDouble() < deviceChangeRate;
        Behavior behavior;
        if (cohort == Cohort.CONTEXT_MIMIC) {
            behavior = Behavior.MIMIC_ALIGNED;
        } else if (scheduleChange && deviceChange) {
            behavior = Behavior.SCHEDULE_AND_DEVICE_CHANGE;
        } else if (scheduleChange) {
            behavior = Behavior.SCHEDULE_CHANGE;
        } else if (deviceChange) {
            behavior = Behavior.DEVICE_CHANGE;
        } else {
            behavior = Behavior.ORDINARY;
        }
        double hour = scheduleChange ? draw(random, .01, .22) : draw(random, .28, .76);
        double deviceProbability = deviceChange ? draw(random, 0, .25) : draw(random, .48, .97);
        return new Example(device, behavior, frequency(random, history, hour),
                deviceFrequency(device, random, history, deviceProbability));
    }

    private static double deviceFrequency(DeviceCase device, Random random, int history, double probability) {
        return device.trusted() ? frequency(random, history, probability) : 0;
    }

    private static double draw(Random random, double min, double max) {
        return min + (max - min) * random.nextDouble();
    }

    private static double frequency(Random random, int history, double probability) {
        int matches = 0;
        for (int index = 0; index < history; index++) {
            if (random.nextDouble() < probability) {
                matches++;
            }
        }
        return (double) matches / history;
    }
}
