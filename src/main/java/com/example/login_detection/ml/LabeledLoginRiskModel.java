package com.example.login_detection.ml;

import java.util.Arrays;

/** Regularized logistic model for labeled login observations with optional additional features. */
public final class LabeledLoginRiskModel {
    private static final int INPUT_WIDTH = 7;
    private static final int MAX_INPUT_WIDTH = 11;
    private static final int FEATURE_COUNT = 9;
    private static final int MAX_ITERATIONS = 1000;
    private static final double L2 = .02;
    private static final double MAX_LOG_INTERVAL = Math.log1p(Long.MAX_VALUE);
    // The training-standardized inputs have at most unit variance per coordinate.
    private static final double STEP_SIZE = 1.0 / (.25 * (FEATURE_COUNT + 1) + L2);

    private final double[] means;
    private final double[] scales;
    private final double[] weights;
    private final int inputWidth;

    private LabeledLoginRiskModel(double[] means, double[] scales, double[] weights, int inputWidth) {
        this.means = means;
        this.scales = scales;
        this.weights = weights;
        this.inputWidth = inputWidth;
    }

    public static LabeledLoginRiskModel fit(double[][] rows, int[] labels) {
        if (rows == null || labels == null || rows.length < 2 || rows.length != labels.length) {
            throw new IllegalArgumentException("Supply matching feature rows and binary labels");
        }

        int width = rows[0] == null ? 0 : rows[0].length;
        if (width < INPUT_WIDTH || width > MAX_INPUT_WIDTH) {
            throw new IllegalArgumentException("Expected seven to eleven complete login features");
        }
        int featureCount = FEATURE_COUNT + (width - INPUT_WIDTH);
        double[][] features = new double[rows.length][];
        double[] means = new double[featureCount];
        int positives = 0;
        for (int index = 0; index < rows.length; index++) {
            int label = labels[index];
            if (label != 0 && label != 1) {
                throw new IllegalArgumentException("Labels must be 0 or 1");
            }
            positives += label;
            double[] row = expand(rows[index], width);
            features[index] = row;
            for (int column = 0; column < featureCount; column++) {
                means[column] += row[column] / rows.length;
            }
        }
        if (positives == 0 || positives == rows.length) {
            throw new IllegalArgumentException("Training needs observations from both classes");
        }

        double[] scales = standardizeTraining(features, means);
        double[] weights = train(features, labels, positives);
        return new LabeledLoginRiskModel(means, scales, weights, width);
    }

    /** Returns the fitted score for a complete row of the same width as the training rows. */
    public double score(double[] row) {
        double[] standardized = expand(row, inputWidth);
        standardize(standardized, means, scales);
        return sigmoid(logit(standardized, weights));
    }

    private static double[] standardizeTraining(double[][] features, double[] means) {
        int featureCount = means.length;
        double[] scales = new double[featureCount];
        for (double[] row : features) {
            for (int column = 0; column < featureCount; column++) {
                double centered = row[column] - means[column];
                scales[column] += centered * centered / features.length;
            }
        }
        for (int column = 0; column < featureCount; column++) {
            scales[column] = scales[column] > 1e-24 ? Math.sqrt(scales[column]) : 1;
        }
        for (double[] row : features) {
            standardize(row, means, scales);
        }
        return scales;
    }

    private static void standardize(double[] row, double[] means, double[] scales) {
        for (int column = 0; column < row.length; column++) {
            row[column] = (row[column] - means[column]) / scales[column];
        }
    }

    private static double[] train(double[][] features, int[] labels, int positives) {
        int featureCount = features[0].length;
        double stepSize = featureCount == FEATURE_COUNT
                ? STEP_SIZE : 1.0 / (.25 * (featureCount + 1) + L2);
        double[] weights = new double[featureCount + 1];
        weights[0] = Math.log((double) positives / (labels.length - positives));
        for (int iteration = 0; iteration < MAX_ITERATIONS; iteration++) {
            double[] gradient = new double[weights.length];
            for (int index = 0; index < features.length; index++) {
                double[] row = features[index];
                double residual = (sigmoid(logit(row, weights)) - labels[index]) / features.length;
                gradient[0] += residual;
                for (int column = 0; column < featureCount; column++) {
                    gradient[column + 1] += residual * row[column];
                }
            }
            double largestStep = 0;
            for (int column = 0; column < weights.length; column++) {
                double regularization = column == 0 ? 0 : L2 * weights[column];
                double step = stepSize * (gradient[column] + regularization);
                weights[column] -= step;
                largestStep = Math.max(largestStep, Math.abs(step));
            }
            if (largestStep < 1e-8) {
                break;
            }
        }
        return weights;
    }

    private static double[] expand(double[] row, int width) {
        if (row == null || row.length != width) {
            throw new IllegalArgumentException("Expected " + width + " complete login features");
        }
        for (int index = 0; index < row.length; index++) {
            double maximum = switch (index) {
                case 0 -> Long.MAX_VALUE;
                case 1 -> MAX_LOG_INTERVAL;
                default -> 1.0;
            };
            if (!Double.isFinite(row[index]) || row[index] < 0 || row[index] > maximum) {
                throw new IllegalArgumentException("Login feature out of range: " + index);
            }
        }
        double failures = Math.log1p(row[0]);
        double logInterval = row[1];
        double concurrentRarity = (1 - row[5]) * (1 - row[6]);
        double rapidFailures = failures / (1 + logInterval);
        double[] expanded = {failures, logInterval, row[2], row[3], row[4], row[5], row[6],
                concurrentRarity, rapidFailures};
        if (width > INPUT_WIDTH) {
            int additionalFeatures = width - INPUT_WIDTH;
            expanded = Arrays.copyOf(expanded, FEATURE_COUNT + additionalFeatures);
            System.arraycopy(row, INPUT_WIDTH, expanded, FEATURE_COUNT, additionalFeatures);
        }
        return expanded;
    }

    private static double logit(double[] features, double[] weights) {
        double value = weights[0];
        for (int column = 0; column < features.length; column++) {
            value += weights[column + 1] * features[column];
        }
        return value;
    }

    private static double sigmoid(double value) {
        double exponential = Math.exp(-Math.abs(value));
        return value >= 0 ? 1 / (1 + exponential) : exponential / (1 + exponential);
    }
}
