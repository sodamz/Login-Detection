package com.example.login_detection.controller;

import com.example.login_detection.service.EmailVerificationService;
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

    public EmailVerificationController(
            EmailVerificationService verificationService,
            PendingLogin pendingLogin
    ) {
        this.verificationService = verificationService;
        this.pendingLogin = pendingLogin;
    }

    @PostMapping("/send")
    public Map<String, String> send(
            Authentication authentication,
            HttpServletRequest request
    ) {
        HttpSession session = pendingLogin.requirePendingSession(authentication, request);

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
        HttpSession session = pendingLogin.requirePendingSession(authentication, request);

        synchronized (session) {
            Long attemptId = pendingLogin.requireAttemptId(session);
            verificationService.verify(
                    authentication.getName(),
                    attemptId,
                    session.getId(),
                    body.code()
            );
            pendingLogin.complete(authentication, attemptId, request, response);
        }

        return Map.of(
                "status", "AUTHENTICATED",
                "message", "이메일 인증 및 로그인이 완료되었습니다."
        );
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
