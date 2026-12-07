package com.example.login_detection.controller;

import com.example.login_detection.service.EmailVerificationService;
import com.example.login_detection.service.LoginAttemptService;
import com.example.login_detection.service.TrustedDeviceService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/auth/email")
public class EmailVerificationController {

    private final EmailVerificationService verificationService;
    private final TrustedDeviceService trustedDeviceService;
    private final LoginAttemptService loginAttemptService;

    private final HttpSessionSecurityContextRepository contextRepository =
            new HttpSessionSecurityContextRepository();

    public EmailVerificationController(
            EmailVerificationService verificationService,
            TrustedDeviceService trustedDeviceService,
            LoginAttemptService loginAttemptService
    ) {
        this.verificationService = verificationService;
        this.trustedDeviceService = trustedDeviceService;
        this.loginAttemptService = loginAttemptService;
    }

    @PostMapping("/send")
    public Map<String, String> send(
            Authentication authentication,
            HttpServletRequest request
    ) {
        HttpSession session = requirePendingSession(
                authentication,
                request
        );

        synchronized (session) {
            verificationService.send(
                    authentication.getName(),
                    requireAttemptId(session),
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
        HttpSession session = requirePendingSession(
                authentication,
                request
        );

        synchronized (session) {
            Long attemptId = requireAttemptId(session);
            verificationService.verify(
                    authentication.getName(),
                    attemptId,
                    session.getId(),
                    body.code()
            );

            // 권한 상승 시 세션 ID 변경
            request.changeSessionId();

            var updated =
                    UsernamePasswordAuthenticationToken.authenticated(
                            authentication.getPrincipal(),
                            null,
                            List.of(
                                    new SimpleGrantedAuthority("FULL_ACCESS")
                            )
                    );

            var context =
                    SecurityContextHolder.createEmptyContext();

            context.setAuthentication(updated);
            SecurityContextHolder.setContext(context);

            contextRepository.saveContext(
                    context,
                    request,
                    response
            );
            Long deviceId = trustedDeviceService.trust(authentication.getName(), request, response);
            loginAttemptService.confirmSuccessfulLogin(authentication.getName(), attemptId, deviceId);
        }

        return Map.of(
                "status", "AUTHENTICATED",
                "message", "이메일 인증 및 로그인이 완료되었습니다."
        );
    }

    private HttpSession requirePendingSession(
            Authentication authentication,
            HttpServletRequest request
    ) {
        boolean pending = authentication != null
                && authentication.isAuthenticated()
                && authentication.getAuthorities().stream()
                .anyMatch(authority ->
                        authority.getAuthority().equals("MFA_PENDING")
                );

        HttpSession session = request.getSession(false);

        if (!pending || session == null) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "추가 인증 대기 상태에서만 사용할 수 있습니다."
            );
        }

        return session;
    }

    private Long requireAttemptId(HttpSession session) {
        Object value = session.getAttribute(LoginAttemptService.SESSION_ATTEMPT_ID);

        if (!(value instanceof Long attemptId)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "로그인 기록이 없습니다. 다시 로그인하세요."
            );
        }

        return attemptId;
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