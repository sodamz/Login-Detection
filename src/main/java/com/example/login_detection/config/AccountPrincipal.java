package com.example.login_detection.config;

import com.example.login_detection.entity.User;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;
import java.util.Objects;

public final class AccountPrincipal extends org.springframework.security.core.userdetails.User {
    private static final long serialVersionUID = 1L;

    private final Long accountId;
    private final long securityRevision;

    public AccountPrincipal(User user) {
        super(user.getEmail(), user.getPassword(), List.of(new SimpleGrantedAuthority("PASSWORD_CHECKED")));
        accountId = user.getId();
        securityRevision = user.getSecurityRevision();
    }

    public Long accountId() {
        return accountId;
    }

    public long securityRevision() {
        return securityRevision;
    }

    public boolean isCurrent(User user) {
        return Objects.equals(accountId, user.getId())
                && getUsername().equals(user.getEmail())
                && securityRevision == user.getSecurityRevision();
    }
}
