package com.example.login_detection;

import com.example.login_detection.service.DeviceFingerprint;
import com.example.login_detection.service.EmailService;
import com.example.login_detection.service.EmailVerificationService;
import com.example.login_detection.service.PasskeyService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Passkey on every login: the password alone never gives access. An account without a passkey proves itself once by
 * email and must register one before it gets in; after that only the passkey (or a recovery code that leads to a
 * new passkey) completes a login, and the email step is refused.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = "login.passkey.required=true")
class PasskeyLoginFlowTests {
    private static final String PASSWORD = "Correct-horse-battery";
    private static final String USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    private final ObjectMapper json = new ObjectMapper();
    private Cookie device;

    @Autowired
    private MockMvc mvc;

    @Autowired
    private EmailVerificationService verification;

    @Autowired
    private PasskeyService passkeys;

    @MockitoBean
    private EmailService email;

    @BeforeEach
    void forgetRateLimits() {
        ((Map<?, ?>) ReflectionTestUtils.getField(verification, "states")).clear();
        ((Map<?, ?>) ReflectionTestUtils.getField(passkeys, "failures")).clear();
    }

    @Test
    void everyLoginEndsWithThePasskey() throws Exception {
        String address = "passkey@example.test";
        signup(address);

        // First login: no passkey yet, so the emailed code bootstraps it, and the passkey must be registered.
        var first = new MockHttpSession();
        JsonNode login = login(first, address);
        assertEquals("MFA_REQUIRED", login.path("status").asString());
        assertEquals("EMAIL", login.path("method").asString());
        assertTrue(login.path("passkeySetupRequired").asBoolean());
        assertEquals(409, send(first, "/api/auth/passkey/options", null).getStatus(), "no passkey to ask for yet");

        var verified = verifyEmail(first, address);
        assertEquals(200, verified.getStatus(), verified.getContentAsString());
        assertEquals("PASSKEY_SETUP_REQUIRED", body(verified).path("status").asString());
        assertEquals(403, me(first), "the email code alone must not give access");
        assertEquals("PASSKEY_SETUP_REQUIRED", status(first).path("status").asString());

        var laptop = new SoftAuthenticator();
        var registered = register(first, laptop);
        assertEquals(200, registered.getStatus(), registered.getContentAsString());
        List<String> codes = strings(body(registered).path("recoveryCodes"));
        assertEquals(8, codes.size());
        assertEquals(200, me(first));
        device = registered.getCookie("TRUSTED_DEVICE");

        // Second login, same trusted laptop: still the passkey, and email is refused.
        var second = new MockHttpSession();
        login = login(second, address);
        assertEquals("PASSKEY", login.path("method").asString());
        assertFalse(login.path("passkeySetupRequired").asBoolean());
        assertEquals(403, me(second));
        assertEquals(403, send(second, "/api/auth/email/send", null).getStatus());
        assertEquals(403, send(second, "/api/auth/passkey/register/options", null).getStatus());

        var options = send(second, "/api/auth/passkey/options", null);
        assertEquals(200, options.getStatus(), options.getContentAsString());
        JsonNode request = body(options);
        assertEquals("required", request.path("userVerification").asString());
        assertEquals(laptop.credentialIdBase64(), request.path("allowCredentials").path(0).path("id").asString());
        String assertion = laptop.authenticate(options.getContentAsString());
        var passed = send(second, "/api/auth/passkey/verify", assertion);
        assertEquals(200, passed.getStatus(), passed.getContentAsString());
        assertEquals(200, me(second));

        // Each challenge can be answered once.
        var replay = new MockHttpSession();
        login(replay, address);
        assertEquals(400, send(replay, "/api/auth/passkey/verify", assertion).getStatus());
        assertEquals(403, me(replay));

        // A different key, or the right key without the PIN check, is refused.
        var stranger = new SoftAuthenticator();
        stranger.register(unrelatedRegistration(), "x");
        assertEquals(400, verifyWith(replay, stranger));
        laptop.userVerified = false;
        assertEquals(400, verifyWith(replay, laptop));
        laptop.userVerified = true;
        assertEquals(403, me(replay));
        assertEquals(200, verifyWith(replay, laptop));
        assertEquals(200, me(replay));

        // Lost laptop: a recovery code leads to registering a new passkey, and works only once.
        var recovering = new MockHttpSession();
        login(recovering, address);
        var recovered = send(recovering, "/api/auth/passkey/recovery",
                json.writeValueAsString(Map.of("code", codes.get(0).toUpperCase())));
        assertEquals(200, recovered.getStatus(), recovered.getContentAsString());
        assertEquals(403, me(recovering));
        var replacement = new SoftAuthenticator();
        var added = register(recovering, replacement);
        assertEquals(200, added.getStatus(), added.getContentAsString());
        assertEquals(8, strings(body(added).path("recoveryCodes")).size(), "a recovery issues a fresh set");
        assertEquals(200, me(recovering));

        var again = new MockHttpSession();
        login(again, address);
        assertEquals(400, send(again, "/api/auth/passkey/recovery",
                json.writeValueAsString(Map.of("code", codes.get(1)))).getStatus(), "old codes were replaced");
        assertEquals(200, verifyWith(again, replacement));

        // Both passkeys are listed; the last one cannot be removed.
        JsonNode list = body(mvc.perform(browser(get("/api/account/passkeys"), again)).andReturn().getResponse());
        assertEquals(2, list.path("passkeys").size());
        assertEquals(200, send(again, "/api/account/passkeys/delete",
                json.writeValueAsString(Map.of("id", laptop.credentialIdBase64()))).getStatus());
        var fresh = new MockHttpSession();
        login(fresh, address);
        assertEquals(200, verifyWith(fresh, replacement));
        assertEquals(409, send(fresh, "/api/account/passkeys/delete",
                json.writeValueAsString(Map.of("id", replacement.credentialIdBase64()))).getStatus());
    }

    @Test
    void anotherAccountsPasskeyCannotCompleteTheLogin() throws Exception {
        String victim = "victim-passkey@example.test";
        String attacker = "attacker-passkey@example.test";
        signup(victim);
        signup(attacker);
        var attackerKey = new SoftAuthenticator();
        enroll(attacker, attackerKey);
        var victimKey = new SoftAuthenticator();
        enroll(victim, victimKey);

        // The attacker knows the victim's password and answers the victim's challenge with their own passkey.
        var session = new MockHttpSession();
        assertEquals("PASSKEY", login(session, victim).path("method").asString());
        assertEquals(400, verifyWith(session, attackerKey));
        assertEquals(403, me(session));
    }

    private void enroll(String address, SoftAuthenticator key) throws Exception {
        forgetRateLimits();
        var session = new MockHttpSession();
        login(session, address);
        assertEquals(200, verifyEmail(session, address).getStatus());
        assertEquals(200, register(session, key).getStatus());
    }

    /** Registration options from some other site: the stranger's key exists but was never registered here. */
    private static String unrelatedRegistration() {
        return "{\"challenge\":\"AAAA\",\"rp\":{\"id\":\"localhost\"},\"user\":{\"id\":\"AAAA\"}}";
    }

    private int verifyWith(MockHttpSession session, SoftAuthenticator key) throws Exception {
        var options = send(session, "/api/auth/passkey/options", null);
        assertEquals(200, options.getStatus(), options.getContentAsString());
        return send(session, "/api/auth/passkey/verify", key.authenticate(options.getContentAsString())).getStatus();
    }

    private MockHttpServletResponse register(MockHttpSession session, SoftAuthenticator key) throws Exception {
        var options = send(session, "/api/auth/passkey/register/options", null);
        assertEquals(200, options.getStatus(), options.getContentAsString());
        JsonNode creation = body(options);
        assertEquals("platform", creation.path("authenticatorSelection").path("authenticatorAttachment").asString());
        assertEquals("required", creation.path("authenticatorSelection").path("userVerification").asString());
        return send(session, "/api/auth/passkey/register", key.register(options.getContentAsString(), "테스트 노트북"));
    }

    private void signup(String address) throws Exception {
        var response = send(new MockHttpSession(), "/api/auth/signup",
                json.writeValueAsString(Map.of("email", address, "username", "Passkey", "password", PASSWORD)));
        assertEquals(2, response.getStatus() / 100, response.getContentAsString());
    }

    private JsonNode login(MockHttpSession session, String address) throws Exception {
        var request = withCsrf(post("/api/auth/login"), session)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", address)
                .param("password", PASSWORD);
        if (device != null) request.cookie(device);
        return body(mvc.perform(request).andReturn().getResponse());
    }

    private MockHttpServletResponse verifyEmail(MockHttpSession session, String address) throws Exception {
        var sent = send(session, "/api/auth/email/send", null);
        assertEquals(200, sent.getStatus(), sent.getContentAsString());
        var code = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendVerificationCode(eq(address), code.capture());
        return send(session, "/api/auth/email/verify", json.writeValueAsString(Map.of("code", code.getValue())));
    }

    private int me(MockHttpSession session) throws Exception {
        return mvc.perform(browser(get("/api/auth/me"), session)).andReturn().getResponse().getStatus();
    }

    private JsonNode status(MockHttpSession session) throws Exception {
        return body(mvc.perform(browser(get("/api/auth/status"), session)).andReturn().getResponse());
    }

    private MockHttpServletResponse send(MockHttpSession session, String path, String content) throws Exception {
        var request = withCsrf(post(path), session);
        if (content != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(content);
        }
        if (device != null) request.cookie(device);
        return mvc.perform(request).andReturn().getResponse();
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    private static List<String> strings(JsonNode array) {
        var values = new ArrayList<String>();
        array.forEach(value -> values.add(value.asString()));
        return values;
    }

    private MockHttpServletRequestBuilder withCsrf(MockHttpServletRequestBuilder request, MockHttpSession session)
            throws Exception {
        var csrf = json.readTree(mvc.perform(browser(get("/api/auth/csrf"), session)).andReturn()
                .getResponse().getContentAsString());
        return browser(request, session).header(csrf.path("headerName").asString(), csrf.path("token").asString());
    }

    private MockHttpServletRequestBuilder browser(MockHttpServletRequestBuilder request, MockHttpSession session) {
        return request.session(session).secure(true)
                .header("User-Agent", USER_AGENT)
                .header(DeviceFingerprint.TIME_ZONE_HEADER, "Asia/Seoul")
                .header(DeviceFingerprint.SCREEN_HEADER, "1920x1080")
                .header(DeviceFingerprint.LANGUAGE_HEADER, "ko-KR");
    }
}
