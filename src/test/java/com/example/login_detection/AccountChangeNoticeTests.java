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
 * Password and email changes need a code from the current mailbox, and each one is reported to the owner with a
 * "this wasn't me" link that ends the sessions of whoever made the change.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AccountChangeNoticeTests extends AuthFlowSupport {

    @MockitoBean
    private MlStepUpPolicy mlPolicy;

    @Autowired
    private AccountVerificationService accountCodes;

    @BeforeEach
    void quietModel() {
        when(mlPolicy.requiresStepUp(any())).thenReturn(false);
        when(mlPolicy.notifiesOwner(any())).thenReturn(false);
        ((Map<?, ?>) ReflectionTestUtils.getField(accountCodes, "accounts")).clear();
    }

    @Test
    void passwordChangeIsReportedAndTheLinkEndsTheSession() throws Exception {
        String address = "notice-password@example.test";
        signup(address);
        var first = new MockHttpSession();
        login(first, address);
        device = verifyEmail(first, address).getCookie("TRUSTED_DEVICE");

        // Trusted browser, nothing unusual: full access with the password alone.
        var session = new MockHttpSession();
        assertEquals("AUTHENTICATED", login(session, address).path("status").asString());
        var other = new MockHttpSession();
        assertEquals("AUTHENTICATED", login(other, address).path("status").asString());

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
        String token = link.getValue().substring(link.getValue().indexOf("=") + 1);
        assertEquals(200, send(new MockHttpSession(), "/api/auth/login-report",
                json.writeValueAsString(Map.of("token", token))).getStatus());
        assertEquals(401, me(other));
    }

    @Test
    void emailChangeWarnsTheOldAddress() throws Exception {
        String address = "notice-email@example.test";
        String moved = "notice-moved@example.test";
        signup(address);
        var session = new MockHttpSession();
        login(session, address);
        assertEquals(200, verifyEmail(session, address).getStatus());

        assertEquals(200, send(session, "/api/auth/account/email/send",
                json.writeValueAsString(Map.of("newEmail", moved))).getStatus());
        var current = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendAccountChangeCode(eq(address), current.capture(), anyString());
        assertEquals(200, send(session, "/api/auth/account/email/verify-current",
                json.writeValueAsString(Map.of("code", current.getValue()))).getStatus());
        var next = ArgumentCaptor.forClass(String.class);
        verify(email, atLeastOnce()).sendAccountChangeCode(eq(moved), next.capture(), anyString());
        var changed = send(session, "/api/auth/account/email/change",
                json.writeValueAsString(Map.of("code", next.getValue())));
        assertEquals(200, changed.getStatus(), changed.getContentAsString());

        verify(email).sendSecurityChangeNotice(
                eq(address), eq("로그인 이메일을 변경했습니다"), anyString(), anyString(), anyString());
    }
}
