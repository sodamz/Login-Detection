package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.dto.LoginFeaturesResponse.AccountBehavior;
import com.example.login_detection.ml.LoginMlScorer.Status;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RbaLoginRiskModelTests {
    private static final LocalDateTime AT = LocalDateTime.of(2026, 12, 8, 9, 0);
    private static final AccountBehavior KNOWN = new AccountBehavior(12, .6, .9, .7);
    private final LoginMlScorer scorer = new LoginMlScorer();
    private final MlStepUpPolicy policy = new MlStepUpPolicy(true, .5, .5);

    private static LoginFeaturesResponse login(boolean newIp, boolean newUa, boolean trusted, AccountBehavior behavior) {
        return new LoginFeaturesResponse(1L, AT, 0, 86_400L, 12, true, newIp, newUa, trusted, behavior);
    }

    @Test
    void vectorFlagsMissingBehaviourAndIgnoresDeviceFrequencyOfUntrustedDevices() {
        double[] known = RbaLoginRiskModel.vector(login(false, false, true, KNOWN), 0, false).orElseThrow();
        assertArrayEquals(new double[] {0, Math.log1p(86_400), 0, 0, 0, .6, .9, 0, 0, 0, 12 / 17.0}, known, 1e-12);

        double[] missing = RbaLoginRiskModel.vector(
                login(true, true, false, new AccountBehavior(2, null, null, null)), 3, true).orElseThrow();
        assertArrayEquals(new double[] {0, Math.log1p(86_400), 1, 1, 1, 0, 0, 1, .5, 1, 12 / 17.0}, missing, 1e-12);

        var noHistory = new LoginFeaturesResponse(1L, AT, 0, null, 0, false, null, null, false, null);
        assertTrue(RbaLoginRiskModel.vector(noHistory, 0, false).isEmpty());
    }

    @Test
    void shippedModelStepsUpATakeoverPatternButNotAnOrdinaryLogin() {
        var ordinary = scorer.assessBehavior(login(false, false, true, KNOWN), 0L, 0L, null, null, false);
        var takeover = scorer.assessBehavior(login(true, true, false, null), 0L, 0L, null, null, true);
        assertEquals(LoginMlScorer.RBA_MODEL_VERSION, ordinary.modelVersion());
        assertEquals(Status.SCORED, ordinary.status());
        assertFalse(policy.requiresStepUp(ordinary));
        assertTrue(policy.requiresStepUp(takeover));
        assertTrue(takeover.score() > ordinary.score());
    }

    @Test
    void withoutTheNetworkVerdictTheSyntheticChainStillScores() {
        var assessment = scorer.assessBehavior(login(false, false, true, KNOWN), 0L, 0L, null, null, null);
        assertEquals(LoginMlScorer.OTP_FAILURE_MODEL_VERSION, assessment.modelVersion());
    }

    /** Set RBA_DATASET_ZIP to rba-dataset.zip (https://zenodo.org/record/6782156) to check the shipped files. */
    @Test
    void shippedTrainingRowsAndCutoffsMatchTheDataSet() throws IOException {
        String zip = System.getenv("RBA_DATASET_ZIP");
        Assumptions.assumeTrue(zip != null && Files.isRegularFile(Path.of(zip)), "RBA_DATASET_ZIP not set");
        var fit = MlRbaEvaluation.shippedFit(Path.of(zip));
        try (var shipped = getClass().getResourceAsStream("/" + LoginMlScorer.RBA_TRAINING_DATA)) {
            assertEquals(String.join("\n", fit.csv()).strip(), new String(shipped.readAllBytes()).strip());
        }
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V10_CUTOFF), fit.stepUp());
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V10_NOTIFY_CUTOFF), fit.notifyCutoff());
        assertEquals(Double.parseDouble(MlStepUpPolicy.DEFAULT_V10_SINGLE_MISMATCH_CUTOFF), fit.singleMismatch());
    }
}
