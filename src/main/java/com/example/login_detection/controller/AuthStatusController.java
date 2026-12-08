package com.example.login_detection.controller;

import org.springframework.security.core.Authentication;
import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.service.TotpService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthStatusController {

    private final TotpService totpService;

    public AuthStatusController(TotpService totpService) {
        this.totpService = totpService;
    }

    @GetMapping("/status")
    public Map<String, Object> status(Authentication authentication) {

        boolean fullAccess = authentication.getAuthorities().stream()
                .anyMatch(authority ->
                        authority.getAuthority().equals("FULL_ACCESS"));

        // A pending login resumes with the same step-up method the login response named.
        boolean totp = authentication.getPrincipal() instanceof AccountPrincipal principal
                && totpService.isEnabled(principal.accountId());

        return Map.of(
                "email", authentication.getName(),
                "status", fullAccess
                        ? "AUTHENTICATED"
                        : "MFA_REQUIRED",
                "fullAccess", fullAccess,
                "method", totp ? "TOTP" : "EMAIL"
        );
    }
}