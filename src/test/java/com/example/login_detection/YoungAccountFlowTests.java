package com.example.login_detection;

import com.example.login_detection.ml.MlStepUpPolicy;
import com.example.login_detection.repository.DetectionResultRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/** While an account is young, a trusted browser on a new IP still needs the email code once for that IP. */
@SpringBootTest
@AutoConfigureMockMvc
class YoungAccountFlowTests extends AuthFlowSupport {
    // Outside the demo location table, so no network signal fires.
    private static final String OTHER_NETWORK = "198.18.0.7";

    @MockitoBean
    private MlStepUpPolicy mlPolicy;

    @Autowired
    private DetectionResultRepository results;

    @BeforeEach
    void quietModel() {
        when(mlPolicy.requiresStepUp(any())).thenReturn(false);
        when(mlPolicy.notifiesOwner(any())).thenReturn(false);
    }

    @Test
    void newIpOnAYoungAccountNeedsTheCodeOnceThenIsKnown() throws Exception {
        String address = "young-account@example.test";
        signup(address);
        var first = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(first, address).path("status").asString());
        device = verifyEmail(first, address).getCookie("TRUSTED_DEVICE");
        assertEquals("AUTHENTICATED", login(new MockHttpSession(), address).path("status").asString());

        remoteAddress = OTHER_NETWORK;
        var elsewhere = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(elsewhere, address).path("status").asString(),
                "trusted browser, but a new IP while the account has few confirmed logins");
        assertEquals("rules-v9", latest(address, "ruleVersion"));
        assertTrue(String.valueOf(latest(address, "reasons")).contains("신규 계정 보호 기간"));

        forgetRateLimits();
        var verified = verifyEmail(elsewhere, address);
        assertEquals(200, verified.getStatus());
        if (verified.getCookie("TRUSTED_DEVICE") != null) device = verified.getCookie("TRUSTED_DEVICE");
        assertEquals("AUTHENTICATED", login(new MockHttpSession(), address).path("status").asString(),
                "the confirmed IP is known afterwards");
    }

    private Object latest(String address, String field) {
        return results.findAll().stream()
                .filter(result -> address.equals(ReflectionTestUtils.getField(result, "email")))
                .map(result -> ReflectionTestUtils.getField(result, field))
                .reduce((first, second) -> second)
                .orElseThrow();
    }
}
