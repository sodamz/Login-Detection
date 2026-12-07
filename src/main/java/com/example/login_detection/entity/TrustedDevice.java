package com.example.login_detection.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(
        name = "trusted_devices",
        indexes = @Index(name = "idx_trusted_device_expiry", columnList = "expires_at")
)
public class TrustedDevice {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 100)
    private String email;

    @Column(name = "token_digest", nullable = false, unique = true, length = 64)
    private String tokenDigest;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "enrolled_at", updatable = false)
    private Instant enrolledAt;

    @Column(name = "last_login_email_mfa_at")
    private Instant lastLoginEmailMfaAt;

    protected TrustedDevice() {
    }

    public TrustedDevice(String email, String tokenDigest, Instant expiresAt, Instant verifiedAt) {
        this.email = email;
        this.tokenDigest = tokenDigest;
        this.expiresAt = expiresAt;
        this.enrolledAt = verifiedAt;
        this.lastLoginEmailMfaAt = verifiedAt;
    }

    public Long getId() {
        return id;
    }

    public void renew(String tokenDigest, Instant expiresAt, Instant verifiedAt) {
        this.tokenDigest = tokenDigest;
        this.expiresAt = expiresAt;
        this.lastLoginEmailMfaAt = verifiedAt;
    }
}
