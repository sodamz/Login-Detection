package com.example.login_detection.controller;

import org.springframework.security.core.Authentication;
import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.config.SecurityConfig;
import com.example.login_detection.repository.UserRepository;
import com.example.login_detection.service.PasskeyService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthStatusController {

    private final PasskeyService passkeyService;
    private final UserRepository userRepository;

    public AuthStatusController(PasskeyService passkeyService, UserRepository userRepository) {
        this.passkeyService = passkeyService;
        this.userRepository = userRepository;
    }

    @GetMapping("/status")
    public Map<String, Object> status(Authentication authentication) {
        boolean fullAccess = has(authentication, "FULL_ACCESS");
        boolean setup = has(authentication, "PASSKEY_SETUP");
        Long accountId = authentication.getPrincipal() instanceof AccountPrincipal principal
                ? principal.accountId() : null;

        // A pending login resumes with the same step the login response named.
        String method = SecurityConfig.secondStep(accountId, passkeyService, userRepository);

        return Map.of(
                "email", authentication.getName(),
                "status", fullAccess ? "AUTHENTICATED" : setup ? "PASSKEY_SETUP_REQUIRED" : "MFA_REQUIRED",
                "fullAccess", fullAccess,
                "method", method,
                "passkeyRequired", passkeyService.isRequired(),
                "passkeySetupRequired", setup || (!fullAccess && passkeyService.isRequired() && !method.equals("PASSKEY"))
        );
    }

    private static boolean has(Authentication authentication, String authority) {
        return authentication.getAuthorities().stream()
                .anyMatch(granted -> granted.getAuthority().equals(authority));
    }
}