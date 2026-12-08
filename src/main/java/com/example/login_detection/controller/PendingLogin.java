package com.example.login_detection.controller;

import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.service.LoginAttemptService;
import com.example.login_detection.service.TrustedDeviceService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

/** Shared by the passkey, email-code and authenticator-app steps: checks the pending login and completes it. */
@Component
class PendingLogin {
    private final TrustedDeviceService trustedDeviceService;
    private final LoginAttemptService loginAttemptService;
    private final HttpSessionSecurityContextRepository contextRepository = new HttpSessionSecurityContextRepository();

    PendingLogin(TrustedDeviceService trustedDeviceService, LoginAttemptService loginAttemptService) {
        this.trustedDeviceService = trustedDeviceService;
        this.loginAttemptService = loginAttemptService;
    }

    HttpSession requirePendingSession(Authentication authentication, HttpServletRequest request) {
        return requireSession(authentication, request, "MFA_PENDING");
    }

    /** A login that passed its first checks and must now register a passkey before it gets full access. */
    HttpSession requireSetupSession(Authentication authentication, HttpServletRequest request) {
        return requireSession(authentication, request, "PASSKEY_SETUP");
    }

    static boolean has(Authentication authentication, String authority) {
        return authentication != null
                && authentication.isAuthenticated()
                && authentication.getAuthorities().stream()
                .anyMatch(granted -> granted.getAuthority().equals(authority));
    }

    private HttpSession requireSession(Authentication authentication, HttpServletRequest request, String authority) {
        boolean pending = has(authentication, authority);

        HttpSession session = request.getSession(false);

        if (!pending || session == null) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "추가 인증 대기 상태에서만 사용할 수 있습니다."
            );
        }

        return session;
    }

    Long requireAttemptId(HttpSession session) {
        Object value = session.getAttribute(LoginAttemptService.SESSION_ATTEMPT_ID);

        if (!(value instanceof Long attemptId)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "로그인 기록이 없습니다. 다시 로그인하세요."
            );
        }

        return attemptId;
    }

    static Long accountId(Authentication authentication) {
        if (authentication.getPrincipal() instanceof AccountPrincipal principal) {
            return principal.accountId();
        }
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "다시 로그인하세요.");
    }

    /** Raises the pending session to full access after its second factor succeeded, and trusts this browser. */
    void complete(
            Authentication authentication, Long attemptId, HttpServletRequest request, HttpServletResponse response
    ) {
        elevate(authentication, "FULL_ACCESS", request, response);

        Long deviceId = trustedDeviceService.trust(authentication.getName(), request, response);
        loginAttemptService.confirmSuccessfulLogin(authentication.getName(), attemptId, deviceId);
    }

    /**
     * Moves a pending login whose email code, app code or recovery code succeeded to the passkey registration step.
     * The browser is not trusted and the login is not confirmed until the passkey is registered.
     */
    void requirePasskeySetup(Authentication authentication, HttpServletRequest request, HttpServletResponse response) {
        elevate(authentication, "PASSKEY_SETUP", request, response);
    }

    private void elevate(
            Authentication authentication, String authority, HttpServletRequest request, HttpServletResponse response
    ) {
        // 권한 상승 시 세션 ID 변경
        request.changeSessionId();

        var updated = UsernamePasswordAuthenticationToken.authenticated(
                authentication.getPrincipal(),
                null,
                List.of(new SimpleGrantedAuthority(authority))
        );

        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(updated);
        SecurityContextHolder.setContext(context);
        contextRepository.saveContext(context, request, response);
    }
}
