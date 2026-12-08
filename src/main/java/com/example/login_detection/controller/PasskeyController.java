package com.example.login_detection.controller;

import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.service.AccountVerificationService;
import com.example.login_detection.service.EmailVerificationService;
import com.example.login_detection.service.LoginAttemptService;
import com.example.login_detection.service.LoginNotificationService;
import com.example.login_detection.service.PasskeyService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;

/**
 * Passkey endpoints. The login step (options, verify, recovery) needs a pending login; registration needs a login
 * in its passkey setup step, or full access plus an emailed code; management needs full access.
 */
@RestController
public class PasskeyController {
    private final PasskeyService passkeys;
    private final EmailVerificationService loginVerification;
    private final PendingLogin pendingLogin;
    private final AccountVerificationService accountCodes;
    private final LoginNotificationService notices;

    public PasskeyController(
            PasskeyService passkeys, EmailVerificationService loginVerification, PendingLogin pendingLogin,
            AccountVerificationService accountCodes, LoginNotificationService notices
    ) {
        this.notices = notices;
        this.passkeys = passkeys;
        this.loginVerification = loginVerification;
        this.pendingLogin = pendingLogin;
        this.accountCodes = accountCodes;
    }

    @PostMapping(value = "/api/auth/passkey/options", produces = MediaType.APPLICATION_JSON_VALUE)
    public String loginOptions(Authentication authentication, HttpServletRequest request) {
        HttpSession session = pendingLogin.requirePendingSession(authentication, request);
        requirePasskeyLogin(authentication);
        synchronized (session) {
            return passkeys.loginOptions(authentication, session);
        }
    }

    @PostMapping(value = "/api/auth/passkey/verify", consumes = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, String> verify(
            @RequestBody String body, Authentication authentication,
            HttpServletRequest request, HttpServletResponse response
    ) {
        HttpSession session = pendingLogin.requirePendingSession(authentication, request);
        Long accountId = requirePasskeyLogin(authentication);
        synchronized (session) {
            Long attemptId = pendingLogin.requireAttemptId(session);
            passkeys.verifyLogin(accountId, authentication, session, body);
            loginVerification.markLoginVerified(authentication.getName(), attemptId);
            pendingLogin.complete(authentication, attemptId, request, response);
            passkeys.markConfirmed(request.getSession());
        }
        return Map.of("status", "AUTHENTICATED", "message", "패스키 확인 및 로그인이 완료되었습니다.");
    }

    /** Lost or broken laptop: a recovery code moves the login to registering a new passkey. */
    @PostMapping("/api/auth/passkey/recovery")
    public Map<String, String> recovery(
            @RequestBody CodeRequest body, Authentication authentication,
            HttpServletRequest request, HttpServletResponse response
    ) {
        HttpSession session = pendingLogin.requirePendingSession(authentication, request);
        Long accountId = requirePasskeyLogin(authentication);
        synchronized (session) {
            Long attemptId = pendingLogin.requireAttemptId(session);
            passkeys.useRecoveryCode(accountId, body.code());
            loginVerification.markLoginVerified(authentication.getName(), attemptId);
            pendingLogin.requirePasskeySetup(authentication, request, response);
        }
        notices.notifySecurityChange(authentication.getName(), attemptId(request),
                "복구 코드로 로그인해 새 패스키 등록을 시작했습니다", request);
        return Map.of(
                "status", "PASSKEY_SETUP_REQUIRED",
                "message", "복구 코드가 확인되었습니다. 이 노트북에 새 패스키를 등록하세요."
        );
    }

    /** Adding a passkey from account settings first needs a code sent to the current email address. */
    @PostMapping("/api/account/passkeys/send-code")
    public Map<String, String> sendSetupCode(Authentication authentication, HttpServletRequest request) {
        HttpSession session = requireFullAccessSession(authentication, request);
        passkeys.requireRecentConfirmation(PendingLogin.accountId(authentication), session);
        accountCodes.sendPasskeySetupCode(principal(authentication), session.getId());
        return Map.of("status", "CODE_SENT", "message", "현재 이메일로 인증번호를 보냈습니다.");
    }

    /**
     * Challenge for a new passkey. During a login's setup step the earlier checks are enough; from account settings
     * the emailed code is required, so a session that got in with the password alone cannot add its own passkey and
     * lock the owner out.
     */
    @PostMapping(value = "/api/auth/passkey/register/options", produces = MediaType.APPLICATION_JSON_VALUE)
    public String registrationOptions(
            @RequestBody(required = false) CodeRequest body, Authentication authentication, HttpServletRequest request
    ) {
        HttpSession session = requireRegistrationSession(authentication, request);
        synchronized (session) {
            if (!PendingLogin.has(authentication, "PASSKEY_SETUP")) {
                passkeys.requireRecentConfirmation(PendingLogin.accountId(authentication), session);
                accountCodes.consumePasskeySetupCode(
                        principal(authentication), session.getId(), body == null || body.code() == null ? "" : body.code());
            }
            return passkeys.registrationOptions(authentication, session);
        }
    }

    @PostMapping(value = "/api/auth/passkey/register", consumes = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> register(
            @RequestBody String body, Authentication authentication,
            HttpServletRequest request, HttpServletResponse response
    ) {
        HttpSession session = requireRegistrationSession(authentication, request);
        Long accountId = PendingLogin.accountId(authentication);
        boolean setup = PendingLogin.has(authentication, "PASSKEY_SETUP");
        List<String> codes;
        synchronized (session) {
            Long attemptId = setup ? pendingLogin.requireAttemptId(session) : null;
            // New recovery codes with the first passkey and after a recovery; adding another passkey keeps them.
            boolean issueCodes = setup || passkeys.status(accountId).recoveryCodesLeft() == 0;
            codes = passkeys.register(accountId, session, body, issueCodes);
            if (setup) {
                pendingLogin.complete(authentication, attemptId, request, response);
            }
            passkeys.markConfirmed(request.getSession());
        }
        notices.notifySecurityChange(authentication.getName(), attemptId(request), "새 패스키를 등록했습니다", request);
        return Map.of(
                "status", "AUTHENTICATED",
                "message", setup ? "패스키 등록 및 로그인이 완료되었습니다." : "패스키를 추가했습니다.",
                "recoveryCodes", codes
        );
    }

    @GetMapping("/api/account/passkeys")
    public PasskeyService.Status list(Authentication authentication) {
        return passkeys.status(PendingLogin.accountId(authentication));
    }

    @PostMapping("/api/account/passkeys/delete")
    public Map<String, String> delete(
            @RequestBody DeleteRequest body, Authentication authentication, HttpServletRequest request
    ) {
        Long accountId = PendingLogin.accountId(authentication);
        HttpSession session = requireFullAccessSession(authentication, request);
        passkeys.requireRecentConfirmation(accountId, session);
        Long attemptId = attemptId(request);
        passkeys.delete(accountId, body.id());
        notices.notifySecurityChange(authentication.getName(), attemptId, "패스키를 삭제했습니다", request);
        return Map.of("message", "패스키를 삭제했습니다. 다른 기기의 로그인도 모두 종료되었습니다.");
    }

    @PostMapping("/api/account/passkeys/recovery-codes")
    public Map<String, Object> newRecoveryCodes(Authentication authentication, HttpServletRequest request) {
        Long accountId = PendingLogin.accountId(authentication);
        passkeys.requireRecentConfirmation(accountId, requireFullAccessSession(authentication, request));
        List<String> codes = passkeys.newRecoveryCodes(accountId);
        notices.notifySecurityChange(authentication.getName(), attemptId(request), "복구 코드를 새로 발급했습니다", request);
        return Map.of(
                "message", "새 복구 코드를 발급했습니다. 이전 코드는 더 이상 쓸 수 없습니다.",
                "recoveryCodes", codes
        );
    }

    /** A passkey check for sensitive changes in a session that got in without one, e.g. with the password alone. */
    @PostMapping(value = "/api/account/passkeys/confirm/options", produces = MediaType.APPLICATION_JSON_VALUE)
    public String confirmOptions(Authentication authentication, HttpServletRequest request) {
        HttpSession session = requireFullAccessSession(authentication, request);
        requirePasskeyLogin(authentication);
        synchronized (session) {
            return passkeys.loginOptions(authentication, session);
        }
    }

    @PostMapping(value = "/api/account/passkeys/confirm", consumes = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, String> confirm(
            @RequestBody String body, Authentication authentication, HttpServletRequest request
    ) {
        HttpSession session = requireFullAccessSession(authentication, request);
        Long accountId = requirePasskeyLogin(authentication);
        synchronized (session) {
            passkeys.verifyLogin(accountId, authentication, session, body);
            passkeys.markConfirmed(session);
        }
        return Map.of("status", "CONFIRMED", "message", "패스키로 확인했습니다.");
    }

    private static Long attemptId(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        return session != null && session.getAttribute(LoginAttemptService.SESSION_ATTEMPT_ID) instanceof Long id
                ? id : null;
    }

    private Long requirePasskeyLogin(Authentication authentication) {
        Long accountId = PendingLogin.accountId(authentication);
        if (!passkeys.hasPasskey(accountId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "등록된 패스키가 없습니다. 이메일 인증을 진행하세요.");
        }
        return accountId;
    }

    private HttpSession requireRegistrationSession(Authentication authentication, HttpServletRequest request) {
        if (PendingLogin.has(authentication, "FULL_ACCESS")) {
            return requireFullAccessSession(authentication, request);
        }
        return pendingLogin.requireSetupSession(authentication, request);
    }

    private static HttpSession requireFullAccessSession(Authentication authentication, HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (!PendingLogin.has(authentication, "FULL_ACCESS") || session == null) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "다시 로그인하세요.");
        }
        return session;
    }

    private static AccountPrincipal principal(Authentication authentication) {
        if (authentication.getPrincipal() instanceof AccountPrincipal principal) {
            return principal;
        }
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "다시 로그인하세요.");
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, String>> handleError(ResponseStatusException exception) {
        String message = exception.getReason() == null ? "요청을 처리하지 못했습니다." : exception.getReason();
        return ResponseEntity.status(exception.getStatusCode()).body(Map.of("message", message));
    }

    public record CodeRequest(String code) {
    }

    public record DeleteRequest(String id) {
    }
}
