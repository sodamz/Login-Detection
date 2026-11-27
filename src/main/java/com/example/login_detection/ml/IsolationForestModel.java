package com.example.login_detection.ml;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/** Educational axis-aligned Isolation Forest. Score is NOT an attack probability. */
public final class IsolationForestModel {
    private record Node(int size, int feature, double split, Node left, Node right) {}
    private final List<Node> trees;
    private final int dimensions;
    private final double[] correction;

    private IsolationForestModel(List<Node> trees, int dimensions, double[] correction) {
        this.trees = List.copyOf(trees);
        this.dimensions = dimensions;
        this.correction = correction;
    }

    public static IsolationForestModel fit(double[][] rows, int treeCount, int sampleSize, long seed) {
        if (rows == null || rows.length < 2 || treeCount < 1 || sampleSize < 2)
            throw new IllegalArgumentException("Need at least two rows/samples and one tree");
        if (rows[0] == null || rows[0].length == 0) throw new IllegalArgumentException("Empty row");
        int dimensions = rows[0].length;
        for (double[] row : rows) validate(row, dimensions);
        int sampleCount = Math.min(sampleSize, rows.length);
        double[] correction = new double[sampleCount + 1];
        double harmonic = 0;
        for (int n = 2; n <= sampleCount; n++) {
            harmonic += 1.0 / (n - 1);
            correction[n] = 2 * harmonic - 2.0 * (n - 1) / n;
        }
        int maxDepth = (int) Math.ceil(Math.log(sampleCount) / Math.log(2));
        Random random = new Random(seed);
        List<Node> trees = new ArrayList<>();
        for (int t = 0; t < treeCount; t++) {
            int[] indices = new int[rows.length];
            for (int i = 0; i < indices.length; i++) indices[i] = i;
            List<double[]> sample = new ArrayList<>();
            for (int i = 0; i < sampleCount; i++) {
                int j = i + random.nextInt(rows.length - i);
                int tmp = indices[i]; indices[i] = indices[j]; indices[j] = tmp;
                sample.add(rows[indices[i]]);
            }
            trees.add(build(sample, dimensions, 0, maxDepth, random));
        }
        return new IsolationForestModel(trees, dimensions, correction);
    }

    private static Node build(List<double[]> rows, int dimensions, int depth, int maxDepth, Random random) {
        if (rows.size() <= 1 || depth >= maxDepth) return new Node(rows.size(), -1, 0, null, null);
        double[] min = rows.getFirst().clone();
        double[] max = min.clone();
        for (double[] row : rows) for (int j = 0; j < dimensions; j++) {
            min[j] = Math.min(min[j], row[j]); max[j] = Math.max(max[j], row[j]);
        }
        int[] varying = new int[dimensions];
        int count = 0;
        for (int j = 0; j < dimensions; j++) if (min[j] < max[j]) varying[count++] = j;
        if (count == 0) return new Node(rows.size(), -1, 0, null, null);
        int feature = varying[random.nextInt(count)];
        double u = random.nextDouble();
        double split = (1 - u) * min[feature] + u * max[feature];
        // Guarantee two nonempty children even at floating-point endpoints.
        if (split <= min[feature]) split = Math.nextUp(min[feature]);
        if (split > max[feature]) split = max[feature];
        List<double[]> left = new ArrayList<>(), right = new ArrayList<>();
        for (double[] row : rows) (row[feature] < split ? left : right).add(row);
        return new Node(rows.size(), feature, split,
                build(left, dimensions, depth + 1, maxDepth, random),
                build(right, dimensions, depth + 1, maxDepth, random));
    }

    public double score(double[] row) {
        validate(row, dimensions);
        double total = 0;
        for (Node root : trees) {
            Node node = root;
            int depth = 0;
            while (node.feature >= 0) {
                node = row[node.feature] < node.split ? node.left : node.right;
                depth++;
            }
            total += depth + correction[node.size];
        }
        return Math.pow(2, -(total / trees.size()) / correction[correction.length - 1]);
    }

    private static void validate(double[] row, int dimensions) {
        if (row == null || row.length != dimensions) throw new IllegalArgumentException("Feature dimension mismatch");
        for (double value : row) if (!Double.isFinite(value)) throw new IllegalArgumentException("Non-finite input");
    }
}
