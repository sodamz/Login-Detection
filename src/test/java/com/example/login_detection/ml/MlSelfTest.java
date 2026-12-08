package com.example.login_detection.ml;

import org.junit.jupiter.api.Test;

/** Dependency-free checks; runs under mvn test, or run main with the production ML classes on the classpath. */
public final class MlSelfTest {
    @Test
    void allChecksPass() {
        main(new String[0]);
    }

    public static void main(String[] args) {
        var a = IsolationForestModel.fit(MlDemo.demoTrainingData(), 200, 256, 42);
        var b = IsolationForestModel.fit(MlDemo.demoTrainingData(), 200, 256, 42);
        double[] normal = LoginFeatureVector.from(MlDemo.features(0, 3600L, false, false, true)).orElseThrow();
        double[] unusual = LoginFeatureVector.from(MlDemo.features(8, 2L, true, true, true)).orElseThrow();
        check(a.score(unusual) > a.score(normal), "synthetic anomaly ranking");
        check(a.score(normal) == b.score(normal), "seed reproducibility");
        check(a.score(normal) > 0 && a.score(normal) <= 1, "score bounds");
        check(LoginFeatureVector.from(MlDemo.features(0, null, null, null, false)).isEmpty(), "missing history");
        check(LoginFeatureVector.from(MlDemo.features(0, 0L, false, false, true)).isPresent(), "zero interval is known");
        check(LoginFeatureVector.from(MlDemo.features(0, 10L, null, false, true)).isEmpty(), "missing IP");
        var identical = IsolationForestModel.fit(new double[][]{{2}, {2}, {2}}, 10, 256, 1);
        check(Math.abs(identical.score(new double[]{2}) - .5) < 1e-12, "identical rows correction");
        var pair = IsolationForestModel.fit(new double[][]{{0}, {1}}, 1, 2, 1);
        check(Math.abs(pair.score(new double[]{0}) - .5) < 1e-12, "two-point score");
        rejects(() -> a.score(new double[]{1}), "dimension");
        rejects(() -> a.score(new double[]{Double.NaN, 1, 0, 0}), "NaN");
        rejects(() -> IsolationForestModel.fit(new double[][]{{0}}, 10, 256, 1), "one row");
        rejects(() -> IsolationForestModel.fit(new double[][]{{0}, {Double.POSITIVE_INFINITY}}, 10, 2, 1), "infinity");
        rejects(() -> LoginFeatureVector.from(MlDemo.features(-1, 10L, false, false, true)), "negative input");
        double before = a.score(normal);
        for (int i = 0; i < 100; i++) a.score(unusual);
        check(before == a.score(normal), "inference does not train");
        System.out.println("PASS: all 14 checks (not a real-data accuracy evaluation)");
    }
    private static void check(boolean ok, String name) { if (!ok) throw new AssertionError(name); }
    private static void rejects(Runnable r, String name) {
        try { r.run(); } catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("Expected rejection: " + name);
    }
}
