package com.example.login_detection.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;

/** One-time backup code for an account whose authenticator app is unavailable. Only a hash is stored. */
@Entity
@Table(
        name = "totp_recovery_codes",
        indexes = @Index(name = "idx_totp_recovery_user", columnList = "user_id")
)
public class TotpRecoveryCode {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "code_hash", nullable = false, length = 64)
    private String codeHash;

    @Column(name = "used_at")
    private Instant usedAt;

    protected TotpRecoveryCode() {
    }

    public TotpRecoveryCode(Long userId, String codeHash) {
        this.userId = userId;
        this.codeHash = codeHash;
    }

    public void markUsed(Instant at) {
        usedAt = at;
    }
}
