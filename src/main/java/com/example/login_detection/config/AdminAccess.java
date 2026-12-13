package com.example.login_detection.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Who may open the detection dashboard: a fully signed-in account (FULL_ACCESS, so it passed any step-up)
 * whose email is listed in login.admin.emails (comma separated). With the property empty nobody is an admin.
 */
@Component
public class AdminAccess {

    private final Set<String> emails;

    public AdminAccess(@Value("${login.admin.emails:}") String emails) {
        this.emails = Arrays.stream(emails.split(","))
                .map(email -> email.trim().toLowerCase(Locale.ROOT))
                .filter(email -> !email.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    public boolean isAdmin(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) return false;
        boolean fullAccess = authentication.getAuthorities().stream()
                .anyMatch(granted -> granted.getAuthority().equals("FULL_ACCESS"));
        return fullAccess && emails.contains(authentication.getName().toLowerCase(Locale.ROOT));
    }
}
