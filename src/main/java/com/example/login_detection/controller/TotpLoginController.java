package com.example.login_detection.controller;

import com.example.login_detection.service.EmailVerificationService;
import com.example.login_detection.service.PasskeyService;
import com.example.login_detection.service.TotpService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

/** Login step-up with an authenticator-app code or a recovery code, for accounts that enabled the app. */
@RestController
@RequestMapping("/api/auth/totp")
public class TotpLoginController {
    private final TotpService totpService;
    private final EmailVerificationService loginVerification;
    private final PendingLogin pendingLogin;
    private final PasskeyService passkeyService;

    public TotpLoginController(
            TotpService totpService, EmailVerificationService loginVerification, PendingLogin pendingLogin,
            PasskeyService passkeyService
    ) {
        this.totpService = totpService;
        this.loginVerification = loginVerification;
        this.pendingLogin = pendingLogin;
        this.passkeyService = passkeyService;
    }

    @PostMapping("/verify")
    public Map<String, String> verify(
            @RequestBody CodeRequest body, Authentication authentication,
            HttpServletRequest request, HttpServletResponse response
    ) {
        HttpSession session = pendingLogin.requirePendingSession(authentication, request);
        Long accountId = PendingLogin.accountId(authentication);
        if (passkeyService.isRequired() && passkeyService.hasPasskey(accountId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "이 계정은 패스키로 확인해야 합니다.");
        }
        if (!totpService.isEnabled(accountId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "이 계정은 이메일로 추가 인증해야 합니다.");
        }

        synchronized (session) {
            Long attemptId = pendingLogin.requireAttemptId(session);
            totpService.verifyForLogin(accountId, body.code());
            loginVerification.markLoginVerified(authentication.getName(), attemptId);
            if (passkeyService.isRequired()) {
                pendingLogin.requirePasskeySetup(authentication, request, response);
            } else {
                pendingLogin.complete(authentication, attemptId, request, response);
            }
        }

        if (passkeyService.isRequired()) {
            return Map.of("status", "PASSKEY_SETUP_REQUIRED", "message", "확인되었습니다. 이 노트북에 패스키를 등록하세요.");
        }
        return Map.of("status", "AUTHENTICATED", "message", "인증 앱 확인 및 로그인이 완료되었습니다.");
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, String>> handleError(ResponseStatusException exception) {
        String message = exception.getReason() == null ? "요청을 처리하지 못했습니다." : exception.getReason();
        return ResponseEntity.status(exception.getStatusCode()).body(Map.of("message", message));
    }

    public record CodeRequest(String code) {
    }
}
