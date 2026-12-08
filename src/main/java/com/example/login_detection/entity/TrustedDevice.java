package com.example.login_detection.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import com.example.login_detection.service.DeviceFingerprint;
import com.example.login_detection.service.KnownDeviceValues;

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

    // Browser characteristics at the most recent email verification on this device.
    @Column(name = "fingerprint_browser", length = 20)
    private String fingerprintBrowser;

    @Column(name = "fingerprint_os", length = 20)
    private String fingerprintOs;

    @Column(name = "fingerprint_screen", length = 11)
    private String fingerprintScreen;

    @Column(name = "fingerprint_time_zone", length = 64)
    private String fingerprintTimeZone;

    @Column(name = "fingerprint_language", length = 35)
    private String fingerprintLanguage;

    // Earlier verified screens, time zones and languages (see KnownDeviceValues).
    @Column(name = "fingerprint_known_values", length = 400)
    private String fingerprintKnownValues;

    protected TrustedDevice() {
    }

    public TrustedDevice(
            String email, String tokenDigest, Instant expiresAt, Instant verifiedAt, DeviceFingerprint fingerprint
    ) {
        this.email = email;
        this.tokenDigest = tokenDigest;
        this.expiresAt = expiresAt;
        this.enrolledAt = verifiedAt;
        this.lastLoginEmailMfaAt = verifiedAt;
        recordFingerprint(fingerprint);
    }

    public Long getId() {
        return id;
    }

    /** The email code was just verified on this browser, so its current characteristics become the baseline. */
    public void renew(String tokenDigest, Instant expiresAt, Instant verifiedAt, DeviceFingerprint fingerprint) {
        this.tokenDigest = tokenDigest;
        this.expiresAt = expiresAt;
        this.lastLoginEmailMfaAt = verifiedAt;
        if (fingerprint != null) {
            var previous = new DeviceFingerprint(fingerprintBrowser, fingerprintOs, fingerprintScreen,
                    fingerprintTimeZone, fingerprintLanguage);
            fingerprintKnownValues = KnownDeviceValues.decode(fingerprintKnownValues)
                    .remember(previous, fingerprint).encode();
        }
        recordFingerprint(fingerprint);
    }

    private void recordFingerprint(DeviceFingerprint fingerprint) {
        if (fingerprint == null) {
            return;
        }
        this.fingerprintBrowser = fingerprint.browser();
        this.fingerprintOs = fingerprint.os();
        this.fingerprintScreen = fingerprint.screen();
        this.fingerprintTimeZone = fingerprint.timeZone();
        this.fingerprintLanguage = fingerprint.language();
    }
}
