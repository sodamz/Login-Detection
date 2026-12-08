package com.example.login_detection;

import com.example.login_detection.ml.MlStepUpPolicy;
import com.example.login_detection.repository.DetectionResultRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * A trusted browser with the right password still gets an email step-up when the network looks wrong: a new
 * country, an unseen cloud or VPN network, or impossible travel since the last confirmed login.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = "login.network.simulation=true")
class NetworkStepUpFlowTests extends AuthFlowSupport {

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
    void networkSignalsStepUpTrustedBrowsers() throws Exception {
        String address = "network-flow@example.test";
        signup(address);
        simulatedLocation = "seoul-home";
        var first = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(first, address).path("status").asString());
        device = verifyEmail(first, address).getCookie("TRUSTED_DEVICE");

        assertEquals("AUTHENTICATED", loginFrom("seoul-home", address));
        assertEquals("AUTHENTICATED", loginFrom("seoul-mobile", address), "same city on a phone network is usual");

        // New country on the trusted browser.
        simulatedLocation = "tokyo";
        var tokyo = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(tokyo, address).path("status").asString());
        assertEquals("rules-v9", latestRuleVersion(address), "network, typing and young-account checks all ran");
        forgetRateLimits();
        var verified = verifyEmail(tokyo, address);
        assertEquals(200, verified.getStatus());
        if (verified.getCookie("TRUSTED_DEVICE") != null) device = verified.getCookie("TRUSTED_DEVICE");
        assertEquals("AUTHENTICATED", loginFrom("tokyo", address), "a confirmed country is known afterwards");

        // Seoul is known, but not one minute after a confirmed login in Tokyo.
        assertEquals("MFA_REQUIRED", loginFrom("seoul-home", address));

        // Cloud servers and VPNs hide the real location.
        assertEquals("MFA_REQUIRED", loginFrom("virginia-cloud", address));
        assertEquals("MFA_REQUIRED", loginFrom("amsterdam-vpn", address));

        // Nothing known about the address (here: localhost): no network signal either way.
        assertEquals("AUTHENTICATED", loginFrom("no-such-place", address));
    }

    private String loginFrom(String location, String address) throws Exception {
        simulatedLocation = location;
        return login(new MockHttpSession(), address).path("status").asString();
    }

    private String latestRuleVersion(String address) {
        return results.findAll().stream()
                .filter(result -> address.equals(ReflectionTestUtils.getField(result, "email")))
                .map(result -> (String) ReflectionTestUtils.getField(result, "ruleVersion"))
                .reduce((first, second) -> second)
                .orElseThrow();
    }
}
