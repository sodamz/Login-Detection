package com.example.login_detection;

import com.example.login_detection.ml.MlStepUpPolicy;
import com.example.login_detection.service.DeviceFingerprint;
import com.example.login_detection.service.EmailService;
import com.example.login_detection.service.EmailVerificationService;
import tools.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * New-login notification: an allowed login the behaviour model flags is emailed to the owner with a one-time
 * "this wasn't me" link, which signs out every session and forgets every trusted device.
 */
@SpringBootTest
@AutoConfigureMockMvc
class LoginNotificationFlowTests {
    private static final String EMAIL = "notice@example.test";
    private static final String PASSWORD = "Correct-horse-battery";
    private static final String USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    private final ObjectMapper json = new ObjectMapper();
    private String timeZone = "Asia/Seoul";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private EmailVerificationService verification;

    @MockitoBean
    private EmailService email;

    // The behaviour model never asks for a step-up here but flags every login for a notification.
    @MockitoBean
    private MlStepUpPolicy mlPolicy;

    @Test
    void reportLinkSignsOutEverywhereAndForgetsTrustedDevices() throws Exception {
        when(mlPolicy.requiresStepUp(any())).thenReturn(false);
        when(mlPolicy.notifiesOwner(any())).thenReturn(true);
        var signup = new MockHttpSession();
        assertEquals(200, mvc.perform(withCsrf(post("/api/auth/signup"), signup)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", EMAIL, "username", "Notice", "password", PASSWORD))))
                .andReturn().getResponse().getStatus() / 100 * 100);

        // A login that needs a second factor is not notified: the owner confirms it themselves.
        var first = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(first, null, "Asia/Seoul"));
        Cookie device = verifyEmail(first);
        assertNotNull(device);
        verify(email, never()).sendNewLoginNotice(anyString(), anyString(), anyString(), anyString(), anyString());

        // An allowed login on the trusted device that the model flags is reported to the owner.
        var allowed = new MockHttpSession();
        assertEquals("AUTHENTICATED", login(allowed, device, "Asia/Seoul"));
        var link = ArgumentCaptor.forClass(String.class);
        verify(email).sendNewLoginNotice(eq(EMAIL), anyString(), anyString(), eq("Chrome / Windows"), link.capture());
        assertTrue(link.getValue().startsWith("http://localhost:8080/?report="), link.getValue());
        String token = link.getValue().substring(link.getValue().indexOf("=") + 1);
        assertEquals(200, mvc.perform(browser(get("/api/auth/me"), allowed)).andReturn().getResponse().getStatus());

        // The owner, from any browser and without a session, reports it.
        assertEquals(200, report(token));
        assertEquals(401, mvc.perform(browser(get("/api/auth/me"), allowed)).andReturn().getResponse().getStatus(),
                "every session must end");
        assertEquals("MFA_REQUIRED", login(new MockHttpSession(), device, "Asia/Seoul"),
                "the device must no longer be trusted");

        // Each link works once; unknown links are refused.
        assertEquals(400, report(token));
        assertEquals(400, report("not-a-real-token"));
    }

    private int report(String token) throws Exception {
        return mvc.perform(withCsrf(post("/api/auth/login-report"), new MockHttpSession())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("token", token))))
                .andReturn().getResponse().getStatus();
    }

    private String login(MockHttpSession session, Cookie device, String browserTimeZone) throws Exception {
        timeZone = browserTimeZone;
        var request = withCsrf(post("/api/auth/login"), session)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", EMAIL)
                .param("password", PASSWORD);
        if (device != null) request.cookie(device);
        MvcResult result = mvc.perform(request).andReturn();
        return json.readTree(result.getResponse().getContentAsString()).path("status").asString();
    }

    private Cookie verifyEmail(MockHttpSession session) throws Exception {
        // The service allows one code per account per 60 seconds; forget earlier sends instead of waiting.
        ((Map<?, ?>) ReflectionTestUtils.getField(verification, "states")).clear();
        var sent = mvc.perform(withCsrf(post("/api/auth/email/send"), session)).andReturn().getResponse();
        assertEquals(200, sent.getStatus(), sent.getContentAsString());
        var code = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendVerificationCode(eq(EMAIL), code.capture());
        MvcResult result = mvc.perform(withCsrf(post("/api/auth/email/verify"), session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("code", code.getValue()))))
                .andReturn();
        assertEquals(200, result.getResponse().getStatus(), result.getResponse().getContentAsString());
        return result.getResponse().getCookie("TRUSTED_DEVICE");
    }

    /** Fetches a CSRF token for this session the way the browser client does, plus fixed browser headers. */
    private MockHttpServletRequestBuilder withCsrf(MockHttpServletRequestBuilder request, MockHttpSession session)
            throws Exception {
        var csrf = json.readTree(mvc.perform(browser(get("/api/auth/csrf"), session)).andReturn()
                .getResponse().getContentAsString());
        return browser(request, session).header(csrf.path("headerName").asString(), csrf.path("token").asString());
    }

    private MockHttpServletRequestBuilder browser(MockHttpServletRequestBuilder request, MockHttpSession session) {
        return request.session(session).secure(true)
                .header("User-Agent", USER_AGENT)
                .header(DeviceFingerprint.TIME_ZONE_HEADER, timeZone)
                .header(DeviceFingerprint.SCREEN_HEADER, "1920x1080")
                .header(DeviceFingerprint.LANGUAGE_HEADER, "ko-KR");
    }

}
