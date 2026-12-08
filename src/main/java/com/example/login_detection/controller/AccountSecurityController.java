package com.example.login_detection.controller;

import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.service.AccountVerificationService;
import com.example.login_detection.service.LoginAttemptService;
import com.example.login_detection.service.LoginNotificationService;
import com.example.login_detection.service.PasskeyService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

@RestController
@RequestMapping("/api/auth/account")
public class AccountSecurityController {
    private final AccountVerificationService verification;
    private final PasskeyService passkeys;
    private final LoginNotificationService notices;

    public AccountSecurityController(
            AccountVerificationService verification, PasskeyService passkeys, LoginNotificationService notices
    ) {
        this.verification = verification;
        this.passkeys = passkeys;
        this.notices = notices;
    }

    @PostMapping("/password/send")
    public Map<String, String> sendPasswordCode(
            @AuthenticationPrincipal AccountPrincipal principal, HttpServletRequest request
    ) {
        String sessionId = sessionId(principal, request);
        passkeys.requireRecentConfirmation(principal.accountId(), request.getSession(false));
        verification.sendPasswordCode(principal, sessionId);
        return result("CODE_SENT", "현재 이메일로 인증번호를 보냈습니다.");
    }

    @PostMapping("/password/change")
    public Map<String, String> changePassword(
            @AuthenticationPrincipal AccountPrincipal principal,
            @Valid @RequestBody PasswordChange body,
            Authentication authentication, HttpServletRequest request, HttpServletResponse response
    ) {
        String sessionId = sessionId(principal, request);
        passkeys.requireRecentConfirmation(principal.accountId(), request.getSession(false));
        Long attemptId = attemptId(request);
        verification.changePassword(principal, sessionId, body.code(), body.newPassword());
        notices.notifySecurityChange(principal.getUsername(), attemptId, "비밀번호를 변경했습니다", request);
        new SecurityContextLogoutHandler().logout(request, response, authentication);
        return result("RELOGIN_REQUIRED", "비밀번호를 변경했습니다. 새 비밀번호로 다시 로그인하세요.");
    }

    @PostMapping("/email/send")
    public Map<String, String> sendCurrentEmailCode(
            @AuthenticationPrincipal AccountPrincipal principal,
            @Valid @RequestBody EmailChange body, HttpServletRequest request
    ) {
        String sessionId = sessionId(principal, request);
        passkeys.requireRecentConfirmation(principal.accountId(), request.getSession(false));
        verification.sendCurrentEmailCode(principal, sessionId, body.newEmail());
        return result("CURRENT_EMAIL_CODE_SENT", "현재 이메일로 인증번호를 보냈습니다.");
    }

    @PostMapping("/email/verify-current")
    public Map<String, String> verifyCurrentEmail(
            @AuthenticationPrincipal AccountPrincipal principal,
            @Valid @RequestBody Code body, HttpServletRequest request
    ) {
        verification.verifyCurrentEmail(principal, sessionId(principal, request), body.code());
        return result("NEW_EMAIL_CODE_SENT", "새 이메일로 인증번호를 보냈습니다.");
    }

    @PostMapping("/email/change")
    public Map<String, String> changeEmail(
            @AuthenticationPrincipal AccountPrincipal principal,
            @Valid @RequestBody Code body,
            Authentication authentication, HttpServletRequest request, HttpServletResponse response
    ) {
        String sessionId = sessionId(principal, request);
        passkeys.requireRecentConfirmation(principal.accountId(), request.getSession(false));
        Long attemptId = attemptId(request);
        String oldEmail = principal.getUsername();
        verification.changeEmail(principal, sessionId, body.code());
        // Warn the old address: the new one may belong to whoever made the change.
        notices.notifySecurityChange(oldEmail, attemptId, "로그인 이메일을 변경했습니다", request);
        new SecurityContextLogoutHandler().logout(request, response, authentication);
        return result("RELOGIN_REQUIRED", "이메일을 변경했습니다. 새 이메일로 다시 로그인하세요.");
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, String>> handleRequestError(ResponseStatusException error) {
        return ResponseEntity.status(error.getStatusCode()).body(Map.of("message", error.getReason()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, String>> handleInvalidFields() {
        return ResponseEntity.badRequest().body(Map.of("message", "이메일, 인증번호 또는 비밀번호 형식을 확인하세요."));
    }

    @ExceptionHandler({DataAccessException.class, TransactionException.class})
    public ResponseEntity<Map<String, String>> handleStorageError() {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(Map.of("message", "계정 변경을 완료하지 못했습니다. 잠시 후 다시 시도하세요."));
    }

    private static String sessionId(AccountPrincipal principal, HttpServletRequest request) {
        var session = request.getSession(false);
        if (principal == null || session == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "다시 로그인하세요.");
        }
        return session.getId();
    }

    private static Long attemptId(HttpServletRequest request) {
        var session = request.getSession(false);
        return session != null && session.getAttribute(LoginAttemptService.SESSION_ATTEMPT_ID) instanceof Long id
                ? id : null;
    }

    private static Map<String, String> result(String status, String message) {
        return Map.of("status", status, "message", message);
    }

    public record PasswordChange(@Pattern(regexp = "[0-9]{6}") @NotBlank String code,
                                 @Size(min = 8, max = 72) @NotBlank String newPassword) {
    }

    public record EmailChange(@Email @Size(max = 100) @NotBlank String newEmail) {
    }

    public record Code(@Pattern(regexp = "[0-9]{6}") @NotBlank String code) {
    }
}
