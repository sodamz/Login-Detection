package com.example.login_detection;

import com.example.login_detection.service.DetectionResultService;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Measures how long a login takes inside the server: the whole login request (password check, recording the
 * attempt, the risk decision and saving it) and, separately, the risk decision alone (signals, ML score, rules
 * and saving the result). Runs only with -DLATENCY_RUNS=n so the normal test suite stays fast.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = "login.network.simulation=true")
class LoginLatencyMeasurement extends AuthFlowSupport {

    private static final int WARM_UP = 30;

    @MockitoSpyBean
    private DetectionResultService detection;

    private final List<Long> decisionNanos = new ArrayList<>();

    @Test
    void measureLoginAndDecisionLatency() throws Exception {
        String runsSetting = System.getProperty("LATENCY_RUNS");
        Assumptions.assumeTrue(runsSetting != null, "LATENCY_RUNS not set");
        int runs = Integer.parseInt(runsSetting);

        doAnswer(invocation -> {
            long start = System.nanoTime();
            Object result = invocation.callRealMethod();
            decisionNanos.add(System.nanoTime() - start);
            return result;
        }).when(detection).analyzeAndSave(anyString(), any());

        String address = "latency@example.test";
        signup(address);
        simulatedLocation = "seoul-home";
        MockHttpSession first = new MockHttpSession();
        login(first, address);
        device = verifyEmail(first, address).getCookie("TRUSTED_DEVICE");

        StringBuilder report = new StringBuilder();
        report.append(measure("trusted device, usual place (allow path)", address, runs));
        var trusted = device;
        device = null;
        report.append(measure("unknown browser (step-up path)", address, runs));
        device = trusted;

        System.out.println("\n===== LOGIN LATENCY (ms) =====\n" + report
                + "JVM " + System.getProperty("java.version") + ", CPUs " + Runtime.getRuntime().availableProcessors()
                + ", H2 in-memory database, MockMvc (no network)\n==============================");
        assertTrue(runs > 0);
    }

    private String measure(String label, String address, int runs) throws Exception {
        long[] login = new long[runs];
        long[] decision = new long[runs];
        for (int i = -WARM_UP; i < runs; i++) {
            MockHttpSession session = new MockHttpSession();
            var request = withCsrf(post("/api/auth/login"), session)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("email", address)
                    .param("password", PASSWORD);
            if (device != null) request.cookie(device);
            decisionNanos.clear();
            long start = System.nanoTime();
            var response = mvc.perform(request).andReturn().getResponse();
            long elapsed = System.nanoTime() - start;
            assertTrue(response.getStatus() / 100 == 2 || response.getStatus() == 401,
                    "status " + response.getStatus());
            if (i >= 0) {
                login[i] = elapsed;
                decision[i] = decisionNanos.isEmpty() ? 0 : decisionNanos.get(0);
            }
        }
        return label + "\n  login request : " + stats(login) + "\n  risk decision : " + stats(decision) + "\n";
    }

    private static String stats(long[] nanos) {
        long[] sorted = nanos.clone();
        Arrays.sort(sorted);
        double mean = Arrays.stream(sorted).average().orElse(0) / 1e6;
        return String.format(Locale.ROOT, "n=%d mean=%.1f p50=%.1f p95=%.1f max=%.1f",
                sorted.length, mean, pct(sorted, 50), pct(sorted, 95), sorted[sorted.length - 1] / 1e6);
    }

    private static double pct(long[] sorted, int p) {
        int index = (int) Math.ceil(p / 100.0 * sorted.length) - 1;
        return sorted[Math.max(0, index)] / 1e6;
    }
}
