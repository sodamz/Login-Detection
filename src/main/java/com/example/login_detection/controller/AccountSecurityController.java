package com.example.login_detection.controller;

import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.service.AccountVerificationService;
import com.example.login_detection.service.TotpService;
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
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/auth/account")
public class AccountSecurityController {
    private final AccountVerificationService verification;
    private final TotpService totp;

    public AccountSecurityController(AccountVerificationService verification, TotpService totp) {
        this.verification = verification;
        this.totp = totp;
    }

    @PostMapping("/password/send")
    public Map<String, String> sendPasswordCode(
            @AuthenticationPrincipal AccountPrincipal principal, HttpServletRequest request
    ) {
        verification.sendPasswordCode(principal, sessionId(principal, request));
        return result("CODE_SENT", "현재 이메일로 인증번호를 보냈습니다.");
    }

    @PostMapping("/password/change")
    public Map<String, String> changePassword(
            @AuthenticationPrincipal AccountPrincipal principal,
            @Valid @RequestBody PasswordChange body,
            Authentication authentication, HttpServletRequest request, HttpServletResponse response
    ) {
        String sessionId = sessionId(principal, request);
        // Checked before the emailed code is used, so a mistyped app code does not waste it.
        totp.requireForSensitiveAction(principal, body.totpCode());
        verification.changePassword(principal, sessionId, body.code(), body.newPassword());
        new SecurityContextLogoutHandler().logout(request, response, authentication);
        return result("RELOGIN_REQUIRED", "비밀번호를 변경했습니다. 새 비밀번호로 다시 로그인하세요.");
    }

    @PostMapping("/email/send")
    public Map<String, String> sendCurrentEmailCode(
            @AuthenticationPrincipal AccountPrincipal principal,
            @Valid @RequestBody EmailChange body, HttpServletRequest request
    ) {
        String sessionId = sessionId(principal, request);
        totp.requireForSensitiveAction(principal, body.totpCode());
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
        verification.changeEmail(principal, sessionId(principal, request), body.code());
        new SecurityContextLogoutHandler().logout(request, response, authentication);
        return result("RELOGIN_REQUIRED", "이메일을 변경했습니다. 새 이메일로 다시 로그인하세요.");
    }

    @GetMapping("/totp")
    public Map<String, Object> totpStatus(@AuthenticationPrincipal AccountPrincipal principal) {
        var status = totp.status(principal);
        return Map.of("enabled", status.enabled(), "recoveryCodesLeft", status.recoveryCodesLeft());
    }

    /** Creates a secret for the app and emails the current address a confirmation code. */
    @PostMapping("/totp/start")
    public Map<String, String> startTotp(
            @AuthenticationPrincipal AccountPrincipal principal, HttpServletRequest request
    ) {
        sessionId(principal, request);
        var setup = totp.start(principal, request.getSession(false));
        return Map.of("status", "TOTP_SETUP_STARTED", "secret", setup.secret(), "otpauthUri", setup.otpauthUri(),
                "message", "인증 앱에 키를 등록하고, 이메일로 받은 인증번호와 앱의 6자리 코드를 입력하세요.");
    }

    @PostMapping("/totp/enable")
    public Map<String, Object> enableTotp(
            @AuthenticationPrincipal AccountPrincipal principal,
            @Valid @RequestBody TotpEnable body,
            Authentication authentication, HttpServletRequest request, HttpServletResponse response
    ) {
        sessionId(principal, request);
        List<String> recoveryCodes = totp.enable(principal, request.getSession(false), body.emailCode(), body.appCode());
        new SecurityContextLogoutHandler().logout(request, response, authentication);
        return Map.of("status", "RELOGIN_REQUIRED", "recoveryCodes", recoveryCodes,
                "message", "인증 앱을 등록했습니다. 복구 코드를 안전한 곳에 보관한 뒤 다시 로그인하세요.");
    }

    @PostMapping("/totp/disable")
    public Map<String, String> disableTotp(
            @AuthenticationPrincipal AccountPrincipal principal,
            @Valid @RequestBody TotpCode body,
            Authentication authentication, HttpServletRequest request, HttpServletResponse response
    ) {
        sessionId(principal, request);
        totp.disable(principal, body.code());
        new SecurityContextLogoutHandler().logout(request, response, authentication);
        return result("RELOGIN_REQUIRED", "인증 앱 등록을 해제했습니다. 다시 로그인하세요.");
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

    private static Map<String, String> result(String status, String message) {
        return Map.of("status", status, "message", message);
    }

    /** totpCode is required only when the account has an authenticator app (app code or recovery code). */
    public record PasswordChange(@Pattern(regexp = "[0-9]{6}") @NotBlank String code,
                                 @Size(min = 8, max = 72) @NotBlank String newPassword,
                                 @Size(max = 20) String totpCode) {
    }

    public record EmailChange(@Email @Size(max = 100) @NotBlank String newEmail, @Size(max = 20) String totpCode) {
    }

    public record TotpEnable(@Pattern(regexp = "[0-9]{6}") @NotBlank String emailCode,
                             @Pattern(regexp = "[0-9]{6}") @NotBlank String appCode) {
    }

    public record TotpCode(@Size(max = 20) @NotBlank String code) {
    }

    public record Code(@Pattern(regexp = "[0-9]{6}") @NotBlank String code) {
    }
}
