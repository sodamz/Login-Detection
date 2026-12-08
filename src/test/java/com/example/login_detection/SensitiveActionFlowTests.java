package com.example.login_detection;

import com.example.login_detection.ml.MlStepUpPolicy;
import com.example.login_detection.service.AccountVerificationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Sensitive account changes after login. On an account with a passkey, a session that got in with the password alone
 * (nothing looked unusual, so no second step was asked) must confirm with the passkey before it can change the
 * password or email, add or remove passkeys or take new recovery codes. Every such change is reported to the owner
 * with a "this wasn't me" link.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = "login.passkey.required=false")
class SensitiveActionFlowTests extends PasskeyFlowSupport {

    @MockitoBean
    private MlStepUpPolicy mlPolicy;

    @Autowired
    private AccountVerificationService accountCodes;

    @BeforeEach
    void quietModel() {
        when(mlPolicy.requiresStepUp(any())).thenReturn(false);
        when(mlPolicy.notifiesOwner(any())).thenReturn(false);
    }

    @Test
    void passwordOnlySessionNeedsThePasskeyForSensitiveChanges() throws Exception {
        String address = "sensitive-passkey@example.test";
        signup(address);
        var first = new MockHttpSession();
        login(first, address);
        var verified = verifyEmail(first, address);
        device = verified.getCookie("TRUSTED_DEVICE");
        var laptop = new SoftAuthenticator();
        assertEquals(200, registerFromSettings(first, laptop, settingsCode(first, address)).getStatus());

        // Trusted laptop, nothing unusual: full access with the password alone.
        var session = new MockHttpSession();
        assertEquals("AUTHENTICATED", login(session, address).path("status").asString());
        forgetAccountCodeLimits();
        assertEquals(428, send(session, "/api/account/passkeys/recovery-codes", null).getStatus());
        assertEquals(428, send(session, "/api/account/passkeys/delete",
                json.writeValueAsString(Map.of("id", laptop.credentialIdBase64()))).getStatus());
        assertEquals(428, send(session, "/api/auth/account/password/send", null).getStatus());
        assertEquals(428, send(session, "/api/auth/account/email/send",
                json.writeValueAsString(Map.of("newEmail", "elsewhere@example.test"))).getStatus());
        assertEquals(428, send(session, "/api/account/passkeys/send-code", null).getStatus());

        // Another key cannot confirm; the account's passkey can.
        var stranger = new SoftAuthenticator();
        stranger.register(unrelatedRegistration(), "x");
        assertEquals(400, confirmWith(session, stranger));
        assertEquals(200, confirmWith(session, laptop));
        var codes = send(session, "/api/account/passkeys/recovery-codes", null);
        assertEquals(200, codes.getStatus(), codes.getContentAsString());
        assertEquals(200, send(session, "/api/auth/account/password/send", null).getStatus());

        // The owner hears about it and can end every session from the email.
        var link = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendSecurityChangeNotice(
                eq(address), eq("복구 코드를 새로 발급했습니다"), anyString(), anyString(), link.capture());
        String token = link.getValue().substring(link.getValue().indexOf("=") + 1);
        assertEquals(200, send(new MockHttpSession(), "/api/auth/login-report",
                json.writeValueAsString(Map.of("token", token))).getStatus());
        assertEquals(401, me(session));
    }

    @Test
    void accountsWithoutPasskeyKeepTheEmailedCode() throws Exception {
        String address = "sensitive-email@example.test";
        signup(address);
        var session = new MockHttpSession();
        login(session, address);
        assertEquals(200, verifyEmail(session, address).getStatus());

        forgetAccountCodeLimits();
        assertEquals(200, send(session, "/api/auth/account/password/send", null).getStatus());
        var code = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendAccountChangeCode(eq(address), code.capture(), anyString());
        var changed = send(session, "/api/auth/account/password/change",
                json.writeValueAsString(Map.of("code", code.getValue(), "newPassword", "Another-horse-battery")));
        assertEquals(200, changed.getStatus(), changed.getContentAsString());
        var link = ArgumentCaptor.forClass(String.class);
        verify(email).sendSecurityChangeNotice(
                eq(address), eq("비밀번호를 변경했습니다"), anyString(), anyString(), link.capture());
        assertTrue(link.getValue().contains("?report="));
    }

    private String settingsCode(MockHttpSession session, String address) throws Exception {
        forgetAccountCodeLimits();
        assertEquals(200, send(session, "/api/account/passkeys/send-code", null).getStatus());
        var code = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendAccountChangeCode(eq(address), code.capture(), anyString());
        return code.getValue();
    }

    private int confirmWith(MockHttpSession session, SoftAuthenticator key) throws Exception {
        var options = send(session, "/api/account/passkeys/confirm/options", null);
        assertEquals(200, options.getStatus(), options.getContentAsString());
        return send(session, "/api/account/passkeys/confirm", key.authenticate(options.getContentAsString()))
                .getStatus();
    }

    /** The service allows one code per account per 60 seconds; forget earlier sends instead of waiting. */
    private void forgetAccountCodeLimits() {
        ((Map<?, ?>) ReflectionTestUtils.getField(accountCodes, "accounts")).clear();
    }
}
