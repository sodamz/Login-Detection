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
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

@RestController
@RequestMapping("/api/auth/email")
public class EmailVerificationController {

    private final EmailVerificationService verificationService;
    private final PendingLogin pendingLogin;
    private final TotpService totpService;
    private final PasskeyService passkeyService;

    public EmailVerificationController(
            EmailVerificationService verificationService,
            PendingLogin pendingLogin,
            TotpService totpService,
            PasskeyService passkeyService
    ) {
        this.verificationService = verificationService;
        this.pendingLogin = pendingLogin;
        this.totpService = totpService;
        this.passkeyService = passkeyService;
    }

    @PostMapping("/send")
    public Map<String, String> send(
            Authentication authentication,
            HttpServletRequest request
    ) {
        HttpSession session = requireEmailStepUp(authentication, request);

        synchronized (session) {
            verificationService.send(
                    authentication.getName(),
                    pendingLogin.requireAttemptId(session),
                    session.getId()
            );
        }

        return Map.of(
                "message",
                "가입한 이메일로 인증번호를 발송했습니다."
        );
    }

    @PostMapping("/verify")
    public Map<String, String> verify(
            @RequestBody VerifyRequest body,
            Authentication authentication,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        HttpSession session = requireEmailStepUp(authentication, request);

        synchronized (session) {
            Long attemptId = pendingLogin.requireAttemptId(session);
            verificationService.verify(
                    authentication.getName(),
                    attemptId,
                    session.getId(),
                    body.code()
            );
            if (passkeyService.isRequired()) {
                // The emailed code only bootstraps an account that has no passkey yet.
                pendingLogin.requirePasskeySetup(authentication, request, response);
            } else {
                pendingLogin.complete(authentication, attemptId, request, response);
            }
        }

        if (passkeyService.isRequired()) {
            return Map.of(
                    "status", "PASSKEY_SETUP_REQUIRED",
                    "message", "이메일 인증이 완료되었습니다. 이 노트북에 패스키를 등록하세요."
            );
        }
        return Map.of(
                "status", "AUTHENTICATED",
                "message", "이메일 인증 및 로그인이 완료되었습니다."
        );
    }

    /** Accounts with a passkey or an authenticator app must not fall back to email, or mailbox access would be enough. */
    private HttpSession requireEmailStepUp(Authentication authentication, HttpServletRequest request) {
        HttpSession session = pendingLogin.requirePendingSession(authentication, request);
        Long accountId = PendingLogin.accountId(authentication);
        if (passkeyService.isRequired() && passkeyService.hasPasskey(accountId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "이 계정은 패스키로 확인해야 합니다.");
        }
        if (totpService.isEnabled(accountId)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "이 계정은 인증 앱 코드로 추가 인증해야 합니다."
            );
        }
        return session;
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, String>> handleError(
            ResponseStatusException exception
    ) {
        String message = exception.getReason() == null
                ? "요청을 처리하지 못했습니다."
                : exception.getReason();

        return ResponseEntity
                .status(exception.getStatusCode())
                .body(Map.of("message", message));
    }

    public record VerifyRequest(String code) {
    }
}
