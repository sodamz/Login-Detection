package com.example.login_detection;

import com.example.login_detection.ml.MlStepUpPolicy;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import tools.jackson.databind.JsonNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Passkey as an optional second step (the default): the risk checks decide when a login needs one. An account that
 * registered a passkey uses it for those logins instead of an emailed code, and the email step is refused. Adding a
 * passkey from settings needs an emailed code, so a session that got in with the password alone cannot add its own.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = "login.passkey.required=false")
class PasskeyStepUpFlowTests extends PasskeyFlowSupport {

    // The behaviour model never asks for a step-up here; the rules do for an unknown browser.
    @MockitoBean
    private MlStepUpPolicy mlPolicy;

    @Test
    void riskyLoginsUseThePasskeyOnceRegistered() throws Exception {
        when(mlPolicy.requiresStepUp(any())).thenReturn(false);
        when(mlPolicy.notifiesOwner(any())).thenReturn(false);
        String address = "stepup-passkey@example.test";
        signup(address);

        // Unknown browser, no passkey yet: email, then full access with no passkey setup.
        var first = new MockHttpSession();
        JsonNode login = login(first, address);
        assertEquals("EMAIL", login.path("method").asString());
        assertFalse(login.path("passkeySetupRequired").asBoolean());
        var verified = verifyEmail(first, address);
        assertEquals("AUTHENTICATED", body(verified).path("status").asString());
        assertEquals(200, me(first));
        device = verified.getCookie("TRUSTED_DEVICE");

        // Adding a passkey needs the emailed code.
        var laptop = new SoftAuthenticator();
        assertEquals(400, registerFromSettings(first, laptop, "000000").getStatus());
        assertEquals(200, send(first, "/api/account/passkeys/send-code", null).getStatus());
        var code = ArgumentCaptor.forClass(String.class);
        verify(email).sendAccountChangeCode(eq(address), code.capture(), anyString());
        var added = registerFromSettings(first, laptop, code.getValue());
        assertEquals(200, added.getStatus(), added.getContentAsString());
        assertEquals(8, strings(body(added).path("recoveryCodes")).size());

        // Trusted laptop and nothing unusual: no second step at all.
        var usual = new MockHttpSession();
        assertEquals("AUTHENTICATED", login(usual, address).path("status").asString());
        assertEquals(200, me(usual));

        // Unknown browser: the passkey, not email.
        device = null;
        var risky = new MockHttpSession();
        login = login(risky, address);
        assertEquals("MFA_REQUIRED", login.path("status").asString());
        assertEquals("PASSKEY", login.path("method").asString());
        assertEquals(403, send(risky, "/api/auth/email/send", null).getStatus());
        assertEquals(403, me(risky));
        assertEquals(200, verifyWith(risky, laptop));
        assertEquals(200, me(risky));
    }
}
