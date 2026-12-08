package com.example.login_detection;

import com.example.login_detection.service.DeviceFingerprint;
import com.example.login_detection.service.EmailService;
import com.example.login_detection.service.EmailVerificationService;
import com.example.login_detection.service.PasskeyService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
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

/** MockMvc client for the passkey flows: signup, login, email codes and a software passkey. */
abstract class PasskeyFlowSupport {
    static final String PASSWORD = "Correct-horse-battery";
    static final String USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    protected final ObjectMapper json = new ObjectMapper();
    protected Cookie device;

    @Autowired
    protected MockMvc mvc;

    @Autowired
    protected EmailVerificationService verification;

    @Autowired
    protected PasskeyService passkeys;

    @MockitoBean
    protected EmailService email;

    @BeforeEach
    void forgetRateLimits() {
        ((Map<?, ?>) ReflectionTestUtils.getField(verification, "states")).clear();
        ((Map<?, ?>) ReflectionTestUtils.getField(passkeys, "failures")).clear();
    }

    protected void enroll(String address, SoftAuthenticator key) throws Exception {
        forgetRateLimits();
        var session = new MockHttpSession();
        login(session, address);
        assertEquals(200, verifyEmail(session, address).getStatus());
        assertEquals(200, register(session, key).getStatus());
    }

    /** Registration options from some other site: the stranger's key exists but was never registered here. */
    protected static String unrelatedRegistration() {
        return "{\"challenge\":\"AAAA\",\"rp\":{\"id\":\"localhost\"},\"user\":{\"id\":\"AAAA\"}}";
    }

    protected int verifyWith(MockHttpSession session, SoftAuthenticator key) throws Exception {
        var options = send(session, "/api/auth/passkey/options", null);
        assertEquals(200, options.getStatus(), options.getContentAsString());
        return send(session, "/api/auth/passkey/verify", key.authenticate(options.getContentAsString())).getStatus();
    }

    protected MockHttpServletResponse register(MockHttpSession session, SoftAuthenticator key) throws Exception {
        var options = send(session, "/api/auth/passkey/register/options", null);
        assertEquals(200, options.getStatus(), options.getContentAsString());
        JsonNode creation = body(options);
        assertEquals("platform", creation.path("authenticatorSelection").path("authenticatorAttachment").asString());
        assertEquals("required", creation.path("authenticatorSelection").path("userVerification").asString());
        return send(session, "/api/auth/passkey/register", key.register(options.getContentAsString(), "테스트 노트북"));
    }

    /** Adds a passkey from account settings, which needs the code emailed to the current address. */
    protected MockHttpServletResponse registerFromSettings(MockHttpSession session, SoftAuthenticator key, String code)
            throws Exception {
        var options = send(session, "/api/auth/passkey/register/options", json.writeValueAsString(Map.of("code", code)));
        if (options.getStatus() != 200) {
            return options;
        }
        return send(session, "/api/auth/passkey/register", key.register(options.getContentAsString(), "설정에서 추가"));
    }

    protected void signup(String address) throws Exception {
        var response = send(new MockHttpSession(), "/api/auth/signup",
                json.writeValueAsString(Map.of("email", address, "username", "Passkey", "password", PASSWORD)));
        assertEquals(2, response.getStatus() / 100, response.getContentAsString());
    }

    protected JsonNode login(MockHttpSession session, String address) throws Exception {
        var request = withCsrf(post("/api/auth/login"), session)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", address)
                .param("password", PASSWORD);
        if (device != null) request.cookie(device);
        return body(mvc.perform(request).andReturn().getResponse());
    }

    protected MockHttpServletResponse verifyEmail(MockHttpSession session, String address) throws Exception {
        var sent = send(session, "/api/auth/email/send", null);
        assertEquals(200, sent.getStatus(), sent.getContentAsString());
        var code = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendVerificationCode(eq(address), code.capture());
        return send(session, "/api/auth/email/verify", json.writeValueAsString(Map.of("code", code.getValue())));
    }

    protected int me(MockHttpSession session) throws Exception {
        return mvc.perform(browser(get("/api/auth/me"), session)).andReturn().getResponse().getStatus();
    }

    protected JsonNode status(MockHttpSession session) throws Exception {
        return body(mvc.perform(browser(get("/api/auth/status"), session)).andReturn().getResponse());
    }

    protected MockHttpServletResponse send(MockHttpSession session, String path, String content) throws Exception {
        var request = withCsrf(post(path), session);
        if (content != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(content);
        }
        if (device != null) request.cookie(device);
        return mvc.perform(request).andReturn().getResponse();
    }

    protected JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    protected static List<String> strings(JsonNode array) {
        var values = new ArrayList<String>();
        array.forEach(value -> values.add(value.asString()));
        return values;
    }

    protected MockHttpServletRequestBuilder withCsrf(MockHttpServletRequestBuilder request, MockHttpSession session)
            throws Exception {
        var csrf = json.readTree(mvc.perform(browser(get("/api/auth/csrf"), session)).andReturn()
                .getResponse().getContentAsString());
        return browser(request, session).header(csrf.path("headerName").asString(), csrf.path("token").asString());
    }

    protected MockHttpServletRequestBuilder browser(MockHttpServletRequestBuilder request, MockHttpSession session) {
        return request.session(session).secure(true)
                .header("User-Agent", USER_AGENT)
                .header(DeviceFingerprint.TIME_ZONE_HEADER, "Asia/Seoul")
                .header(DeviceFingerprint.SCREEN_HEADER, "1920x1080")
                .header(DeviceFingerprint.LANGUAGE_HEADER, "ko-KR");
    }
}
