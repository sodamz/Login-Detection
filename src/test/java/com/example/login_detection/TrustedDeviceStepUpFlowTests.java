package com.example.login_detection;

import com.example.login_detection.repository.LoginAttemptRepository;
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
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * End-to-end login flow on an in-memory database: a trusted device is allowed while its browser characteristics
 * match, asked for an email code when they change, and allowed again once the change has been verified.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TrustedDeviceStepUpFlowTests {
    private static final String EMAIL = "flow@example.test";
    private static final String PASSWORD = "Correct-horse-battery";
    private static final String USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    private final ObjectMapper json = new ObjectMapper();
    // Like app.js, every request from the simulated browser carries its current characteristics.
    private String timeZone = "Asia/Seoul";
    private String screen = "1920x1080";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private LoginAttemptRepository attempts;

    @Autowired
    private EmailVerificationService verification;

    @MockitoBean
    private EmailService email;

    @Test
    void fingerprintChangeOnTrustedDeviceRequiresEmailOnceThenBecomesTheNewBaseline() throws Exception {
        var signup = new MockHttpSession();
        assertEquals(200, mvc.perform(withCsrf(post("/api/auth/signup"), signup)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", EMAIL, "username", "Flow", "password", PASSWORD))))
                .andReturn().getResponse().getStatus() / 100 * 100);

        // First login from this browser: not yet trusted, so the email code registers the device.
        var first = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(first, null, "Asia/Seoul"));
        Cookie device = verifyEmail(first);
        assertNotNull(device, "verifying the email code must register the trusted device");

        // Same browser, same characteristics: allowed without a code.
        assertEquals("AUTHENTICATED", login(new MockHttpSession(), device, "Asia/Seoul"));
        assertEquals(0, latestAttempt().getDeviceFingerprintMismatches());

        // Same device cookie, different time zone: one mismatch, so an email code is required.
        var travelling = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(travelling, device, "Europe/Paris"));
        assertEquals(1, latestAttempt().getDeviceFingerprintMismatches());

        // Passing the code makes the new time zone the baseline; the renewed cookie is then allowed directly.
        // Like a browser, the verification request carries the device cookie, so the same device is renewed.
        Cookie renewed = verifyEmail(travelling, EMAIL, device);
        assertNotNull(renewed);
        assertEquals("AUTHENTICATED", login(new MockHttpSession(), renewed, "Europe/Paris"));

        // Back home: Seoul was verified on this device before, so it is still recognised.
        assertEquals("AUTHENTICATED", login(new MockHttpSession(), renewed, "Asia/Seoul"));
        assertEquals(0, latestAttempt().getDeviceFingerprintMismatches());
        // A time zone and a screen never verified here: two differences always need the code.
        screen = "1280x720";
        assertEquals("MFA_REQUIRED", login(new MockHttpSession(), renewed, "America/New_York"));
        assertEquals(2, latestAttempt().getDeviceFingerprintMismatches());
    }

    /**
     * On a trusted device a failure that is the real password with a common typo is forgiven, while a failure that
     * looks like a guess makes the following successful login ask for an email code.
     */
    @Test
    void guessedPasswordFailureOnTrustedDeviceRequiresEmailButTyposDoNot() throws Exception {
        String account = "typo@example.test";
        var signup = new MockHttpSession();
        mvc.perform(withCsrf(post("/api/auth/signup"), signup)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", account, "username", "Typo", "password", PASSWORD))));
        var first = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(first, null, "Asia/Seoul", account, PASSWORD));
        Cookie device = verifyEmail(first, account);

        // Caps lock left on, then the right password: allowed without a code.
        assertEquals(401, failedStatus(device, account, swapCase(PASSWORD)));
        assertEquals(Boolean.TRUE, latestAttempt(account).getTypoNearMiss());
        assertEquals("AUTHENTICATED", login(new MockHttpSession(), device, "Asia/Seoul", account, PASSWORD));

        // A different password first: the successful login now needs the email code.
        assertEquals(401, failedStatus(device, account, "Summer2024!"));
        assertEquals(Boolean.FALSE, latestAttempt(account).getTypoNearMiss());
        assertEquals("MFA_REQUIRED", login(new MockHttpSession(), device, "Asia/Seoul", account, PASSWORD));
    }

    private int failedStatus(Cookie device, String account, String password) throws Exception {
        var request = withCsrf(post("/api/auth/login"), new MockHttpSession())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", account)
                .param("password", password)
                .cookie(device);
        return mvc.perform(request).andReturn().getResponse().getStatus();
    }

    private static String swapCase(String value) {
        var swapped = new StringBuilder();
        for (char c : value.toCharArray()) {
            swapped.append(Character.isUpperCase(c) ? Character.toLowerCase(c) : Character.toUpperCase(c));
        }
        return swapped.toString();
    }

    private String login(MockHttpSession session, Cookie device, String browserTimeZone) throws Exception {
        return login(session, device, browserTimeZone, EMAIL, PASSWORD);
    }

    private String login(MockHttpSession session, Cookie device, String browserTimeZone, String account,
                         String password) throws Exception {
        timeZone = browserTimeZone;
        var request = withCsrf(post("/api/auth/login"), session)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("email", account)
                .param("password", password);
        if (device != null) request.cookie(device);
        MvcResult result = mvc.perform(request).andReturn();
        return json.readTree(result.getResponse().getContentAsString()).path("status").asString();
    }

    private Cookie verifyEmail(MockHttpSession session) throws Exception {
        return verifyEmail(session, EMAIL);
    }

    private Cookie verifyEmail(MockHttpSession session, String account) throws Exception {
        return verifyEmail(session, account, null);
    }

    private Cookie verifyEmail(MockHttpSession session, String account, Cookie device) throws Exception {
        // The service allows one code per account per 60 seconds; forget earlier sends instead of waiting.
        ((Map<?, ?>) ReflectionTestUtils.getField(verification, "states")).clear();
        var sent = mvc.perform(withCsrf(post("/api/auth/email/send"), session)).andReturn().getResponse();
        assertEquals(200, sent.getStatus(), sent.getContentAsString());
        var code = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendVerificationCode(eq(account), code.capture());
        var verifyRequest = withCsrf(post("/api/auth/email/verify"), session)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("code", code.getValue())));
        if (device != null) verifyRequest.cookie(device);
        MvcResult result = mvc.perform(verifyRequest).andReturn();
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
                .header(DeviceFingerprint.SCREEN_HEADER, screen)
                .header(DeviceFingerprint.LANGUAGE_HEADER, "ko-KR");
    }

    private com.example.login_detection.entity.LoginAttempt latestAttempt() {
        return latestAttempt(EMAIL);
    }

    private com.example.login_detection.entity.LoginAttempt latestAttempt(String account) {
        return attempts.findFirstByEmailOrderByAttemptedAtDescIdDesc(account).orElseThrow();
    }
}
