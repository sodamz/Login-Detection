package com.example.login_detection.service;

import com.example.login_detection.ml.MlCmuKeystrokeEvaluation;
import com.example.login_detection.service.TypingRhythmPolicy.Status;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TypingRhythmPolicyTests {

    private static double[] rhythm(double base, int i) {
        double[] values = new double[16];
        for (int f = 0; f < values.length; f++) values[f] = base + (f < 8 ? 0 : 80) + ((i * 7 + f * 3) % 11) * 2;
        return values;
    }

    private static List<double[]> typed(int count) {
        var history = new ArrayList<double[]>();
        for (int i = 0; i < count; i++) history.add(rhythm(100, i));
        return history;
    }

    /**
     * The cutoff comes from real typists. The CMU data is not bundled: set CMU_KEYSTROKE_CSV to
     * DSL-StrongPasswordData.csv (https://www.cs.cmu.edu/~keystroke/) to check it.
     */
    @Test
    void cutoffMatchesTheCalibrationOnRealTypists() throws Exception {
        String data = System.getenv("CMU_KEYSTROKE_CSV");
        Assumptions.assumeTrue(data != null && Files.exists(Path.of(data)), "CMU_KEYSTROKE_CSV not set");
        assertEquals(MlCmuKeystrokeEvaluation.calibrate(Path.of(data)), TypingRhythmPolicy.CUTOFF, 1e-12);
        assertArrayEquals(MlCmuKeystrokeEvaluation.calibrateEarly(Path.of(data)), TypingRhythmPolicy.EARLY_CUTOFFS, 1e-12);
    }

    @Test
    void learnsBeforeJudging() {
        assertEquals(Status.LEARNING, TypingRhythmPolicy.assess(rhythm(300, 0), typed(4)).status());
    }

    @Test
    void judgesFromFiveLoginsWithTheCutoffForThatHistory() {
        var stranger = TypingRhythmPolicy.assess(rhythm(180, 3), typed(5));
        assertEquals(Status.UNUSUAL, stranger.status());
        assertTrue(stranger.reasons().get(0).contains(TypingRhythm.format(TypingRhythmPolicy.EARLY_CUTOFFS[0])));
        assertEquals(Status.USUAL, TypingRhythmPolicy.assess(rhythm(100, 3), typed(7)).status());
        assertEquals(TypingRhythmPolicy.CUTOFF, TypingRhythmPolicy.cutoff(TypingRhythmPolicy.MIN_HISTORY));
        assertEquals(TypingRhythmPolicy.EARLY_CUTOFFS[4], TypingRhythmPolicy.cutoff(TypingRhythmPolicy.MIN_HISTORY - 1));
    }

    @Test
    void usualRhythmPassesAndAStrangerStepsUp() {
        var usual = TypingRhythmPolicy.assess(rhythm(100, 3), typed(12));
        assertEquals(Status.USUAL, usual.status());
        assertFalse(usual.stepUp());
        var stranger = TypingRhythmPolicy.assess(rhythm(180, 3), typed(12));
        assertEquals(Status.UNUSUAL, stranger.status());
        assertTrue(stranger.stepUp());
    }

    @Test
    void missingRhythmStepsUpOnlyAfterAStreakOfTypedLogins() {
        assertTrue(TypingRhythmPolicy.assess(null, typed(10)).stepUp());
        var withManager = new ArrayList<double[]>(typed(12));
        withManager.add(0, null);
        assertFalse(TypingRhythmPolicy.assess(null, withManager).stepUp(), "a confirmed autofill ends the streak");
        assertFalse(TypingRhythmPolicy.assess(null, typed(9)).stepUp());
        assertEquals(Status.NOT_TYPED, TypingRhythmPolicy.assess(null, Arrays.asList(new double[12][])).status());
    }
}
