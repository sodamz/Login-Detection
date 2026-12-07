package com.example.login_detection.controller;

import com.example.login_detection.dto.LoginHistoryResponse;
import com.example.login_detection.service.LoginAttemptService;
import com.example.login_detection.service.LoginHistoryService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class SessionController {

    private final LoginHistoryService loginHistoryService;

    public SessionController(LoginHistoryService loginHistoryService) {
        this.loginHistoryService = loginHistoryService;
    }

    @GetMapping("/csrf")
    public Map<String, String> csrf(CsrfToken csrfToken) {
        return Map.of(
                "headerName", csrfToken.getHeaderName(),
                "token", csrfToken.getToken()
        );
    }

    @GetMapping("/login-history")
    public ResponseEntity<LoginHistoryResponse> loginHistory(
            Authentication authentication,
            HttpServletRequest request
    ) {
        var session = request.getSession(false);
        Object sessionAttempt = session == null
                ? null
                : session.getAttribute(LoginAttemptService.SESSION_ATTEMPT_ID);
        Long attemptId = sessionAttempt instanceof Long id ? id : null;

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(loginHistoryService.getHistory(authentication.getName(), attemptId));
    }

    @GetMapping("/me")
    public Map<String, String> me(Authentication authentication) {
        return Map.of(
                "email", authentication.getName(),
                "message", "로그인 상태입니다."
        );
    }
}