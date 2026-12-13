package com.example.login_detection.controller;

import com.example.login_detection.config.AdminAccess;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthStatusController {

    private final AdminAccess adminAccess;

    public AuthStatusController(AdminAccess adminAccess) {
        this.adminAccess = adminAccess;
    }

    @GetMapping("/status")
    public Map<String, Object> status(Authentication authentication) {
        boolean fullAccess = authentication.getAuthorities().stream()
                .anyMatch(granted -> granted.getAuthority().equals("FULL_ACCESS"));

        return Map.of(
                "email", authentication.getName(),
                "status", fullAccess ? "AUTHENTICATED" : "MFA_REQUIRED",
                "fullAccess", fullAccess,
                "admin", adminAccess.isAdmin(authentication)
        );
    }
}
