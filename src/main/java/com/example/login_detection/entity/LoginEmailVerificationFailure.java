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
@Table(name = "login_email_verification_failures", indexes = @Index(
        name = "idx_login_email_failure_account_time", columnList = "account_id, failed_at"))
public class LoginEmailVerificationFailure {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "account_id", nullable = false, updatable = false)
    private Long accountId;

    @Column(name = "failed_at", nullable = false, updatable = false)
    private Instant failedAt;

    protected LoginEmailVerificationFailure() {
    }

    public LoginEmailVerificationFailure(Long accountId, Instant failedAt) {
        this.accountId = accountId;
        this.failedAt = failedAt;
    }
}
