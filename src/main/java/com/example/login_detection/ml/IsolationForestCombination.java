package com.example.login_detection.ml;

import com.example.login_detection.ml.MlRbaEvaluation.Group;
import com.example.login_detection.ml.MlRbaEvaluation.Sample;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.function.ToDoubleFunction;

/**
 * Would the web's isolation-forest score (stored with every detection, not used to decide) help V10? Same
 * user-grouped folds, training rows and 5% budget of the allowed normal logins as V10's own cross-validation.
 * A: the isolation-forest score as a twelfth feature. B: step up when V10 or the isolation forest is high, with
 * the budget split between them. The baseline is refitted here the same way, so all three see identical rows.
 */
final class IsolationForestCombination {
    private static final double[] FOREST_SHARES = {.01, .02, .03};
    private static final double MISSING_FOREST = .5;

    private IsolationForestCombination() {
    }

    record Scores(double v10, double withForest) {
    }

    static void evaluate(List<Sample> samples) {
        var scores = new HashMap<Sample, Scores>();
        // flagged[0] = V10 alone, [1] = A, [2 + i] = B with FOREST_SHARES[i], [last] = isolation forest alone
        int variants = 3 + FOREST_SHARES.length;
        var flagged = new HashMap<Sample, boolean[]>();
        double[] normalRate = new double[variants];
        long missing = samples.stream().filter(s -> !Double.isFinite(s.iforest())).count();

        for (int fold = 0; fold < MlRbaEvaluation.FOLDS; fold++) {
            int k = fold;
            var pool = samples.stream().filter(s -> s.fold() != k).toList();
            var training = training(pool);
            int[] labels = training.stream().mapToInt(s -> s.group() == Group.TAKEOVER ? 1 : 0).toArray();
            var base = LabeledLoginRiskModel.fit(training.stream().map(Sample::v10).toArray(double[][]::new), labels);
            var withForest = LabeledLoginRiskModel.fit(training.stream().map(IsolationForestCombination::widened)
                    .toArray(double[][]::new), labels);

            var allowedNormals = pool.stream().filter(s -> s.group() == Group.NORMAL && s.allowedWithoutMl()).toList();
            double baseCut = top(allowedNormals, s -> base.score(s.v10()), MlRbaEvaluation.STEP_UP_SHARE);
            double forestCut = top(allowedNormals, IsolationForestCombination::forest, MlRbaEvaluation.STEP_UP_SHARE);
            double withCut = top(allowedNormals, s -> withForest.score(widened(s)), MlRbaEvaluation.STEP_UP_SHARE);
            double[][] orCuts = new double[FOREST_SHARES.length][];
            for (int i = 0; i < FOREST_SHARES.length; i++) {
                orCuts[i] = orCutoffs(allowedNormals, base, FOREST_SHARES[i]);
            }

            for (Sample s : samples) {
                if (s.fold() != k) continue;
                double b = base.score(s.v10()), w = withForest.score(widened(s)), f = forest(s);
                scores.put(s, new Scores(b, w));
                boolean[] flags = new boolean[variants];
                flags[0] = b > baseCut;
                flags[1] = w > withCut;
                for (int i = 0; i < FOREST_SHARES.length; i++) {
                    flags[2 + i] = f > orCuts[i][1] || b > orCuts[i][0];
                }
                flags[variants - 1] = f > forestCut;
                flagged.put(s, flags);
            }
        }

        var allowed = samples.stream().filter(Sample::allowedWithoutMl).toList();
        System.out.printf(Locale.ROOT, "%nISOLATION FOREST + V10, %d-fold cross-validation by user (isolation forest "
                + "missing for %d of %,d rows, set to %.1f)%n", MlRbaEvaluation.FOLDS, missing, samples.size(),
                MISSING_FOREST);
        for (Group g : List.of(Group.TAKEOVER, Group.ATTACK_IP)) {
            System.out.printf(Locale.ROOT, "  AUC %-9s all: forest %s  V10 %s  A %s | rules would allow: forest %s  "
                            + "V10 %s  A %s%n", g,
                    auc(samples, g, IsolationForestCombination::forest), auc(samples, g, s -> scores.get(s).v10()),
                    auc(samples, g, s -> scores.get(s).withForest()),
                    auc(allowed, g, IsolationForestCombination::forest), auc(allowed, g, s -> scores.get(s).v10()),
                    auc(allowed, g, s -> scores.get(s).withForest()));
        }
        var allowedNormals = allowed.stream().filter(s -> s.group() == Group.NORMAL).toList();
        var ties = new HashMap<Double, Long>();
        allowedNormals.forEach(s -> ties.merge(forest(s), 1L, Long::sum));
        System.out.printf(Locale.ROOT, "  allowed normal logins: %d distinct forest scores, the most common held by "
                + "%.1f%%%n", ties.size(), MlRbaEvaluation.pct(Collections.max(ties.values()), allowedNormals.size()));
        var names = new ArrayList<String>(List.of("V10 alone", "A: forest as feature"));
        for (double share : FOREST_SHARES) {
            names.add(String.format(Locale.ROOT, "B: V10 or forest (forest %.0f%%)", share * 100));
        }
        names.add("isolation forest alone");
        System.out.println("  Step-ups among logins the rules allow (budget: at most 5% of allowed normal logins in "
                + "training; score strictly above the cutoff):");
        System.out.printf(Locale.ROOT, "    %-32s %14s %16s %14s%n", "variant", "takeovers", "attack IP", "normal");
        for (int v = 0; v < variants; v++) {
            int variant = v;
            System.out.printf(Locale.ROOT, "    %-32s %14s %16s %14s%n", names.get(v),
                    caught(allowed, Group.TAKEOVER, flagged, variant),
                    caught(allowed, Group.ATTACK_IP, flagged, variant),
                    caught(allowed, Group.NORMAL, flagged, variant));
        }
    }

    private static String caught(List<Sample> allowed, Group group, Map<Sample, boolean[]> flagged, int variant) {
        var rows = allowed.stream().filter(s -> s.group() == group).toList();
        long hit = rows.stream().filter(s -> flagged.get(s)[variant]).count();
        return group == Group.TAKEOVER
                ? String.format(Locale.ROOT, "%d of %d", hit, rows.size())
                : String.format(Locale.ROOT, "%.2f%%", MlRbaEvaluation.pct(hit, rows.size()));
    }

    /** Same rows as V10's fit: every takeover in the pool and TRAINING_NORMALS of its normals (fixed seed). */
    private static List<Sample> training(List<Sample> pool) {
        var normals = new ArrayList<>(pool.stream().filter(s -> s.group() == Group.NORMAL).toList());
        Collections.shuffle(normals, new Random(2026120801L));
        var rows = new ArrayList<>(pool.stream().filter(s -> s.group() == Group.TAKEOVER).toList());
        rows.addAll(normals.subList(0, Math.min(MlRbaEvaluation.TRAINING_NORMALS, normals.size())));
        return rows;
    }

    static double forest(Sample s) {
        return Double.isFinite(s.iforest()) ? s.iforest() : MISSING_FOREST;
    }

    private static double[] widened(Sample s) {
        double[] row = Arrays.copyOf(s.v10(), s.v10().length + 1);
        row[row.length - 1] = Math.min(1, Math.max(0, forest(s)));
        return row;
    }

    /**
     * The cutoff that steps up (score strictly above it) at most the given share of the logins. Strict, because the
     * isolation forest gives many logins the same score: a tie at the cutoff must not overrun the budget.
     */
    private static double top(List<Sample> rows, ToDoubleFunction<Sample> score, double share) {
        double[] sorted = rows.stream().mapToDouble(score).sorted().toArray();
        int keep = (int) Math.floor(sorted.length * share);
        return keep == 0 ? Double.POSITIVE_INFINITY : sorted[sorted.length - keep - 1];
    }

    /** Forest cutoff at its share, then the V10 cutoff that fills the rest of the 5% budget: {v10, forest}. */
    private static double[] orCutoffs(List<Sample> allowedNormals, LabeledLoginRiskModel base, double forestShare) {
        double forestCut = top(allowedNormals, IsolationForestCombination::forest, forestShare);
        long budget = Math.round(allowedNormals.size() * MlRbaEvaluation.STEP_UP_SHARE);
        double[] rest = allowedNormals.stream().filter(s -> !(forest(s) > forestCut))
                .mapToDouble(s -> base.score(s.v10())).sorted().toArray();
        long left = Math.max(0, budget - (allowedNormals.size() - rest.length));
        double v10Cut = left == 0 ? Double.POSITIVE_INFINITY : rest[(int) Math.max(0, rest.length - left - 1)];
        return new double[] {v10Cut, forestCut};
    }

    private static String auc(List<Sample> rows, Group positive, ToDoubleFunction<Sample> score) {
        double[] p = rows.stream().filter(s -> s.group() == positive).mapToDouble(score).sorted().toArray();
        double[] n = rows.stream().filter(s -> s.group() == Group.NORMAL).mapToDouble(score).sorted().toArray();
        if (p.length == 0 || n.length == 0) return "n/a";
        return String.format(Locale.ROOT, "%.3f", MlRbaEvaluation.auc(p, n));
    }
}
