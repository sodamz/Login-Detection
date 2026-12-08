package com.example.login_detection.service;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

class TypingRhythmTests {

    @Test
    void keepsOnlySixteenNumbersWhateverThePasswordLength() {
        double[] eight = TypingRhythm.features("90,100,110,120,130,140,150,160;200,210,220,230,240,250,260", 8);
        double[] twelve = TypingRhythm.features(
                "90,95,100,105,110,115,120,125,130,135,140,160;200,205,210,215,220,225,230,235,240,245,260", 12);
        assertEquals(2 * TypingRhythm.POINTS, eight.length);
        assertEquals(2 * TypingRhythm.POINTS, twelve.length);
        assertEquals(90, eight[0]);
        assertEquals(160, twelve[TypingRhythm.POINTS - 1]);
        assertArrayEquals(eight, TypingRhythm.decode(TypingRhythm.encode(eight)), .5, "stored as whole ms");
    }

    @Test
    void rejectsSamplesThatDoNotMatchThePassword() {
        String sample = "90,100,110,120,130,140,150,160;200,210,220,230,240,250,260";
        assertNull(TypingRhythm.features(sample, 9), "autofill or edits change the key count");
        assertNull(TypingRhythm.features(null, 8));
        assertNull(TypingRhythm.features("a,b;c", 2));
        assertNull(TypingRhythm.features("90,9999;100", 2), "out of range");
        assertNull(TypingRhythm.features("90,100;x", 2), "nothing measured");
    }

    @Test
    void fillsAGapAroundACorrectionWithTheMedian() {
        double[] features = TypingRhythm.features("100,100,100,100,100,100,100,100;200,x,200,200,200,200,200", 8);
        assertNotNull(features);
        for (int i = TypingRhythm.POINTS; i < features.length; i++) assertEquals(200, features[i], 1e-9);
    }

    @Test
    void distanceIsZeroAtTheAverageAndGrowsWithDifference() {
        double[] a = new double[16], b = new double[16], c = new double[16];
        java.util.Arrays.fill(a, 100);
        java.util.Arrays.fill(b, 120);
        java.util.Arrays.fill(c, 110);
        var history = List.of(a, b);
        assertEquals(0, TypingRhythm.distance(c, history), 1e-9);
        double[] slow = new double[16];
        java.util.Arrays.fill(slow, 160);
        assertEquals(5, TypingRhythm.distance(slow, history), 1e-9);
    }
}
