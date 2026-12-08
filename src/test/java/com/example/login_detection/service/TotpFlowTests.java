package com.example.login_detection.service;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * End-to-end authenticator-app flow: enrolling needs both the emailed code and an app code; afterwards logins and
 * password changes need the app (or a one-time recovery code), and the email path alone is refused.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TotpFlowTests {
    private static final String EMAIL = "totp@example.test";
    private static final String PASSWORD = "Correct-horse-battery";
    private static final String NEW_PASSWORD = "Another-long-password";

    private final ObjectMapper json = new ObjectMapper();

    @Autowired
    private MockMvc mvc;

    @Autowired
    private EmailVerificationService loginCodes;

    @Autowired
    private AccountVerificationService accountCodes;

    @MockitoBean
    private EmailService email;

    @Test
    void authenticatorAppReplacesEmailForStepUpAndProtectsPasswordChanges() throws Exception {
        assertEquals(201, call(post("/api/auth/signup"), new MockHttpSession(),
                Map.of("email", EMAIL, "username", "Totp", "password", PASSWORD)).getStatus());

        // Before enrolling, a new browser confirms the login by email.
        var first = new MockHttpSession();
        JsonNode login = body(login(first, PASSWORD));
        assertEquals("EMAIL", login.path("method").asString());
        completeEmailLogin(first);

        // Enrolling: the app code is checked first, so a typo does not use up the emailed code.
        forgetRateLimits();
        JsonNode setup = body(call(post("/api/auth/account/totp/start"), first, null));
        byte[] key = TotpCodes.decodeBase32(setup.path("secret").asString());
        assertTrue(setup.path("otpauthUri").asString().startsWith("otpauth://totp/"));
        String setupCode = lastAccountCode("인증 앱");
        long now = TotpCodes.step(Instant.now());
        String wrongApp = TotpCodes.code(key, now + 5);
        assertEquals(400, call(post("/api/auth/account/totp/enable"), first,
                Map.of("emailCode", setupCode, "appCode", wrongApp)).getStatus());
        String enrolCode = TotpCodes.code(key, now);
        MockHttpServletResponse enabled = call(post("/api/auth/account/totp/enable"), first,
                Map.of("emailCode", setupCode, "appCode", enrolCode));
        assertEquals(200, enabled.getStatus(), enabled.getContentAsString());
        JsonNode recovery = body(enabled).path("recoveryCodes");
        assertEquals(8, recovery.size());
        // Enrolling ends the session that did it, like a password change.
        assertEquals(401, mvc.perform(get("/api/auth/me").session(first)).andReturn().getResponse().getStatus());

        // A new login must use the app; the email step-up is refused even when called directly.
        var second = new MockHttpSession();
        assertEquals("TOTP", body(login(second, PASSWORD)).path("method").asString());
        assertEquals(403, call(post("/api/auth/email/send"), second, null).getStatus());
        assertEquals(400, totpLogin(second, enrolCode).getStatus(), "an already used code must not be accepted again");
        String fresh = TotpCodes.code(key, TotpCodes.step(Instant.now()) + 1);
        assertEquals(200, totpLogin(second, fresh).getStatus());

        // Changing the password needs the app as well; the emailed code alone is not enough.
        forgetRateLimits();
        assertEquals(200, call(post("/api/auth/account/password/send"), second, null).getStatus());
        String passwordCode = lastAccountCode("비밀번호");
        assertEquals(400, call(post("/api/auth/account/password/change"), second,
                Map.of("code", passwordCode, "newPassword", NEW_PASSWORD)).getStatus());
        String firstRecovery = recovery.get(0).asString();
        MockHttpServletResponse changed = call(post("/api/auth/account/password/change"), second,
                Map.of("code", passwordCode, "newPassword", NEW_PASSWORD, "totpCode", firstRecovery));
        assertEquals(200, changed.getStatus(), changed.getContentAsString());

        // Each recovery code works once.
        var third = new MockHttpSession();
        assertEquals("TOTP", body(login(third, NEW_PASSWORD)).path("method").asString());
        assertEquals(400, totpLogin(third, firstRecovery).getStatus());
        assertEquals(200, totpLogin(third, recovery.get(1).asString().toUpperCase().replace("-", " ")).getStatus());
        assertEquals("6", body(mvc.perform(get("/api/auth/account/totp").session(third)).andReturn().getResponse())
                .path("recoveryCodesLeft").asString());
    }

    private MockHttpServletResponse login(MockHttpSession session, String password) throws Exception {
        var request = withCsrf(post("/api/auth/login"), session)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", EMAIL)
                .param("password", password);
        return mvc.perform(request).andReturn().getResponse();
    }

    private void completeEmailLogin(MockHttpSession session) throws Exception {
        forgetRateLimits();
        assertEquals(200, call(post("/api/auth/email/send"), session, null).getStatus());
        var code = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendVerificationCode(eq(EMAIL), code.capture());
        assertEquals(200, call(post("/api/auth/email/verify"), session, Map.of("code", code.getValue())).getStatus());
    }

    private MockHttpServletResponse totpLogin(MockHttpSession session, String code) throws Exception {
        return call(post("/api/auth/totp/verify"), session, Map.of("code", code));
    }

    private String lastAccountCode(String purpose) {
        var code = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendAccountChangeCode(eq(EMAIL), code.capture(), contains(purpose));
        return code.getValue();
    }

    /** Both email services allow one code per account per minute; forget earlier sends instead of waiting. */
    private void forgetRateLimits() {
        ((Map<?, ?>) ReflectionTestUtils.getField(loginCodes, "states")).clear();
        ((Map<?, ?>) ReflectionTestUtils.getField(accountCodes, "accounts")).clear();
    }

    private MockHttpServletResponse call(MockHttpServletRequestBuilder request, MockHttpSession session,
                                         Map<String, String> payload) throws Exception {
        var prepared = withCsrf(request, session);
        if (payload != null) {
            prepared.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(payload));
        }
        return mvc.perform(prepared).andReturn().getResponse();
    }

    private MockHttpServletRequestBuilder withCsrf(MockHttpServletRequestBuilder request, MockHttpSession session)
            throws Exception {
        JsonNode csrf = body(mvc.perform(get("/api/auth/csrf").session(session).secure(true)).andReturn().getResponse());
        return request.session(session).secure(true)
                .header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")
                .header(csrf.path("headerName").asString(), csrf.path("token").asString());
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }
}
