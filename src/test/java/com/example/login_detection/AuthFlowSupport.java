package com.example.login_detection;

import com.example.login_detection.service.DeviceFingerprint;
import com.example.login_detection.service.EmailService;
import com.example.login_detection.service.EmailVerificationService;
import com.example.login_detection.service.NetworkLocator;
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

/** MockMvc client for the login flows: signup, login and emailed codes. */
abstract class AuthFlowSupport {
    static final String PASSWORD = "Correct-horse-battery";
    static final String USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    protected final ObjectMapper json = new ObjectMapper();
    protected Cookie device;
    // Demo location preset sent with every request (only honoured with login.network.simulation=true).
    protected String simulatedLocation;
    /** The client address of the next requests; null keeps MockMvc's 127.0.0.1. */
    protected String remoteAddress;
    // Password key timings sent with the login form (see TypingRhythm); null sends none.
    protected String typing;

    @Autowired
    protected MockMvc mvc;

    @Autowired
    protected EmailVerificationService verification;

    @MockitoBean
    protected EmailService email;

    @BeforeEach
    void forgetRateLimits() {
        ((Map<?, ?>) ReflectionTestUtils.getField(verification, "states")).clear();
    }

    protected void signup(String address) throws Exception {
        var response = send(new MockHttpSession(), "/api/auth/signup",
                json.writeValueAsString(Map.of("email", address, "username", "Member", "password", PASSWORD)));
        assertEquals(2, response.getStatus() / 100, response.getContentAsString());
    }

    protected JsonNode login(MockHttpSession session, String address) throws Exception {
        var request = withCsrf(post("/api/auth/login"), session)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", address)
                .param("password", PASSWORD);
        if (device != null) request.cookie(device);
        if (typing != null) request.param("typing", typing);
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
        if (simulatedLocation != null) request.header(NetworkLocator.SIMULATION_HEADER, simulatedLocation);
        if (remoteAddress != null) {
            String address = remoteAddress;
            request.with(r -> {
                r.setRemoteAddr(address);
                return r;
            });
        }
        return request.session(session).secure(true)
                .header("User-Agent", USER_AGENT)
                .header(DeviceFingerprint.TIME_ZONE_HEADER, "Asia/Seoul")
                .header(DeviceFingerprint.SCREEN_HEADER, "1920x1080")
                .header(DeviceFingerprint.LANGUAGE_HEADER, "ko-KR");
    }
}
