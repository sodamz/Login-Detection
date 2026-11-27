package com.example.login_detection.ml;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Random;

/** Synthetic feature cases, NOT real HTTP logs or measured attack evidence. Java 21. */
public final class SyntheticDatasetGenerator {
    private static final String HEADER = "source,split,case_id,user_id,scenario,label,"
            + "failedAttemptsLast10Minutes,secondsSincePreviousAttempt,"
            + "verifiedHistoryCount,hasVerifiedHistory,newIp,newUserAgent";

    private enum Scenario {
        USUAL(0), ENVIRONMENT_CHANGE(0), PASSWORD_TYPO(0),
        RAPID_GUESSING(1), SLOW_GUESSING(1), STOLEN_PASSWORD_MIMIC(1),
        NEW_LEGITIMATE(0), NEW_ATTACKER(1);
        final int label;
        Scenario(int label) { this.label = label; }
    }

    public static void main(String[] args) throws IOException {
        if (args.length > 1) throw new IllegalArgumentException("Usage: optional output parent directory");
        Path parent = Path.of(args.length == 1 ? args[0] : "data").toAbsolutePath();
        Files.createDirectories(parent);
        // A fresh directory prevents accidental destruction of previously frozen test data.
        Path out = Files.createTempDirectory(parent, "synthetic-v1-");
        write(out, "train", 2026112701L, new int[]{1200, 300, 300, 0, 0, 0, 0, 0});
        write(out, "validation", 2026112702L, new int[]{200, 100, 50, 100, 50, 50, 25, 25});
        write(out, "test", 2026112703L, new int[]{200, 100, 50, 100, 50, 50, 25, 25});
        Files.writeString(out.resolve("README.txt"), """
                SYNTHETIC FEATURE DATA v1 - not real-world performance evidence.
                train: 1800 known-history normal cases only.
                validation/test: 600 each (375 normal / 225 attack); 50 each have no history.
                label: scenario intent (0 normal, 1 attack), NEVER a model/rule prediction.
                Train ONLY on the four feature columns after applying LoginFeatureVector:
                failures, log1p(seconds), newIp(0/1), newUserAgent(0/1).
                Never feed label, scenario, case_id, user_id, split or source to the model.
                Empty interval/IP/UA = unknown. Do NOT replace them with zero.
                Exclude insufficient-history cases from ML scoring and report their count separately.
                They are retained here to test the additional-authentication policy later.
                Rows are independent hypothetical feature snapshots, NOT reconstructed event histories.
                Users/case IDs are disjoint across splits; each case represents a different fake user.
                Equal feature vectors can occur legitimately across different cases and labels.
                Stolen-password mimic uses the SAME distribution as usual logins on purpose.
                The current features cannot reliably separate those two scenarios.
                No IPs, emails, passwords or real personal information are present.
                No model has been trained by this generator. No thresholds have been chosen.
                Freeze test data before tuning. Tune only on validation, not test scores.
                Report synthetic results separately from later API/real-data scenario results.
                """, StandardCharsets.UTF_8);
        System.out.println("SYNTHETIC ONLY: data generated; model not trained.");
        System.out.println("train.csv: 1800 rows");
        System.out.println("validation.csv: 600 rows");
        System.out.println("test.csv: 600 rows");
        System.out.println("Saved to: " + out);
    }

    private static void write(Path out, String split, long seed, int[] counts) throws IOException {
        Random r = new Random(seed);
        int id = 0;
        try (BufferedWriter w = Files.newBufferedWriter(out.resolve(split + ".csv"), StandardCharsets.UTF_8)) {
            w.write(HEADER); w.newLine();
            for (Scenario scenario : Scenario.values()) {
                for (int n = 0; n < counts[scenario.ordinal()]; n++) {
                    id++;
                    int failures = r.nextDouble() < .15 ? 1 : 0;
                    long seconds = Math.round(Math.exp(7.5 + r.nextGaussian() * 1.2));
                    seconds = Math.max(1, Math.min(172800, seconds));
                    if (seconds > 600) failures = 0;
                    boolean ip = r.nextDouble() < .04, ua = r.nextDouble() < .02;
                    int history = 5 + r.nextInt(96);
                    boolean known = true;
                    switch (scenario) {
                        case ENVIRONMENT_CHANGE -> { ip = true; ua = r.nextBoolean(); }
                        case PASSWORD_TYPO -> { failures = 1 + r.nextInt(4); seconds = 5 + r.nextInt(176); }
                        case RAPID_GUESSING -> {
                            failures = 3 + r.nextInt(18); seconds = 1 + r.nextInt(30);
                            ip = r.nextBoolean(); ua = r.nextBoolean();
                        }
                        case SLOW_GUESSING -> {
                            failures = 1 + r.nextInt(2); seconds = 120 + r.nextInt(121);
                            ip = r.nextBoolean(); ua = r.nextBoolean();
                        }
                        case NEW_LEGITIMATE, NEW_ATTACKER -> { known = false; history = 0; failures = 0; }
                        // A stolen password with matching context can look identical to a normal login.
                        case USUAL, STOLEN_PASSWORD_MIMIC -> { }
                    }
                    String caseId = split + "-case-" + id;
                    String userId = split + "-user-" + id;
                    w.write(String.format(Locale.ROOT, "synthetic-v1,%s,%s,%s,%s,%d,%d,%s,%d,%s,%s,%s",
                            split, caseId, userId, scenario, scenario.label, failures,
                            known ? Long.toString(seconds) : "", history, known,
                            known ? Boolean.toString(ip) : "", known ? Boolean.toString(ua) : ""));
                    w.newLine();
                }
            }
        }
    }
}
