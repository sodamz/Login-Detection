package com.example.login_detection.controller;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthStatusController {

    @GetMapping("/status")
    public Map<String, Object> status(Authentication authentication) {

        boolean fullAccess = authentication.getAuthorities().stream()
                .anyMatch(authority ->
                        authority.getAuthority().equals("FULL_ACCESS"));

        return Map.of(
                "email", authentication.getName(),
                "status", fullAccess
                        ? "AUTHENTICATED"
                        : "MFA_REQUIRED",
                "fullAccess", fullAccess
        );
    }
}