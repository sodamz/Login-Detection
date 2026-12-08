package com.example.login_detection.entity;

import jakarta.persistence.*;

import java.time.Instant;

/** One-time code that lets the owner register a new passkey after losing the device. Only a hash is stored. */
@Entity
@Table(
        name = "passkey_recovery_codes",
        indexes = @Index(name = "idx_passkey_recovery_user", columnList = "user_id")
)
public class PasskeyRecoveryCode {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "code_hash", nullable = false, length = 64)
    private String codeHash;

    @Column(name = "used_at")
    private Instant usedAt;

    protected PasskeyRecoveryCode() {
    }

    public PasskeyRecoveryCode(Long userId, String codeHash) {
        this.userId = userId;
        this.codeHash = codeHash;
    }

    public void markUsed(Instant at) {
        usedAt = at;
    }
}
