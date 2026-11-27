package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import java.time.LocalDateTime;
import java.util.Random;

/** Run this main method in IntelliJ. No Spring context, DB, SMTP or Python. */
public final class MlDemo {
    static LoginFeaturesResponse features(long failures, Long seconds, Boolean ip, Boolean ua, boolean history) {
        return new LoginFeaturesResponse(1L, LocalDateTime.of(2026, 1, 1, 0, 0),
                failures, seconds, history ? 10 : 0, history, ip, ua);
    }

    static double[][] demoTrainingData() {
        Random r = new Random(42);
        double[][] rows = new double[1000][];
        for (int i = 0; i < rows.length; i++) {
            rows[i] = LoginFeatureVector.from(features(
                    r.nextDouble() < .15 ? 1L : 0L,
                    300L + r.nextInt(7200),
                    r.nextDouble() < .12, r.nextDouble() < .05, true)).orElseThrow();
        }
        return rows;
    }

    public static void main(String[] args) {
        IsolationForestModel model = IsolationForestModel.fit(demoTrainingData(), 200, 256, 42);
        System.out.println("DEMO ONLY: synthetic data, no risk threshold, no performance claim.");
        print(model, "usual login", features(0, 3600L, false, false, true));
        print(model, "changed IP (may be legitimate)", features(0, 3600L, true, false, true));
        print(model, "rapid repeated failures", features(8, 2L, true, true, true));
        print(model, "no verified history", features(0, null, null, null, false));
    }

    private static void print(IsolationForestModel model, String label, LoginFeaturesResponse f) {
        var vector = LoginFeatureVector.from(f);
        if (vector.isEmpty()) System.out.println(label + ": INSUFFICIENT_DATA (no ML score)");
        else System.out.printf(java.util.Locale.ROOT, "%s: score=%.6f%n", label, model.score(vector.get()));
    }
}
