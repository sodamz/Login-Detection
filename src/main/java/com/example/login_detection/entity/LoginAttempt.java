package com.example.login_detection.entity;

import com.example.login_detection.service.NetworkLocation;
import com.example.login_detection.service.TypingRhythm;
import jakarta.persistence.*;

import java.time.LocalDateTime;
import java.time.ZoneId;

@Entity
@Table(
        name = "login_attempts",
        indexes = {
                @Index(
                        name = "idx_login_attempt_email_time",
                        columnList = "email, attempted_at"
                ),
                @Index(
                        name = "idx_login_attempt_ip_failure_time",
                        columnList = "ip_address, success, attempted_at, id, email"
                )
        }
)
public class LoginAttempt {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 100)
    private String email;

    @Column(name = "ip_address", nullable = false, length = 45)
    private String ipAddress;

    @Column(name = "user_agent", nullable = false, length = 1000)
    private String userAgent;

    @Column(nullable = false)
    private boolean success;

    @Enumerated(EnumType.STRING)
    @Column(
            name = "trust_status",
            nullable = false,
            length = 20,
            columnDefinition = "varchar(20)"
    )
    private TrustStatus trustStatus = TrustStatus.UNVERIFIED;

    // Snapshot at password verification time. Older and failed attempts have no device check.
    @Column(name = "trusted_device", updatable = false)
    private Boolean trustedDevice;

    @Column(name = "trusted_device_age_seconds", updatable = false)
    private Long trustedDeviceAgeSeconds;

    @Column(name = "trusted_device_last_mfa_age_seconds", updatable = false)
    private Long trustedDeviceLastMfaAgeSeconds;

    @Column(name = "device_fingerprint_mismatches", updatable = false)
    private Integer deviceFingerprintMismatches;

    @Column(name = "behavior_device_id")
    private Long behaviorDeviceId;

    @Column(name = "behavior_confirmed_at")
    private LocalDateTime behaviorConfirmedAt;

    // On a failed attempt: whether the password was the real one with a common typo (see PasswordTypoChecker).
    @Column(name = "typo_near_miss", updatable = false)
    private Boolean typoNearMiss;

    // SHA-256 of the "this wasn't me" link token sent in a new-login notification.
    @Column(name = "report_token_hash", length = 64, unique = true)
    private String reportTokenHash;

    @Column(name = "reported_at")
    private LocalDateTime reportedAt;

    // Where the IP address (or the demo's simulated location) places the login. Null when unknown.
    @Column(name = "network_country", length = 2, updatable = false)
    private String networkCountry;

    @Column(name = "network_place", length = 100, updatable = false)
    private String networkPlace;

    @Column(name = "network_latitude", updatable = false)
    private Double networkLatitude;

    @Column(name = "network_longitude", updatable = false)
    private Double networkLongitude;

    @Enumerated(EnumType.STRING)
    @Column(name = "network_kind", length = 20, updatable = false, columnDefinition = "varchar(20)")
    private NetworkLocation.Kind networkKind;

    // Password typing rhythm: 16 resampled timings in ms (see TypingRhythm). No keys, not even the length.
    @Column(name = "typing_rhythm", length = 200, updatable = false)
    private String typingRhythm;

    @Column(name = "attempted_at", nullable = false, updatable = false)
    private LocalDateTime attemptedAt;

    protected LoginAttempt() {
    }

    public LoginAttempt(
            String email,
            String ipAddress,
            String userAgent,
            boolean success,
            Boolean trustedDevice,
            Long behaviorDeviceId
    ) {
        this(email, ipAddress, userAgent, success, trustedDevice, behaviorDeviceId,
                LocalDateTime.now(ZoneId.of("Asia/Seoul")), null, null, null);
    }

    public LoginAttempt(
            String email,
            String ipAddress,
            String userAgent,
            boolean success,
            Boolean trustedDevice,
            Long behaviorDeviceId,
            LocalDateTime attemptedAt,
            Long trustedDeviceAgeSeconds,
            Long trustedDeviceLastMfaAgeSeconds,
            Integer deviceFingerprintMismatches
    ) {
        this.email = email;
        this.ipAddress = ipAddress;
        this.userAgent = userAgent;
        this.success = success;
        this.trustedDevice = trustedDevice;
        this.behaviorDeviceId = behaviorDeviceId;
        this.trustStatus = TrustStatus.UNVERIFIED;
        this.attemptedAt = attemptedAt;
        this.trustedDeviceAgeSeconds = trustedDeviceAgeSeconds;
        this.trustedDeviceLastMfaAgeSeconds = trustedDeviceLastMfaAgeSeconds;
        this.deviceFingerprintMismatches = deviceFingerprintMismatches;
    }

    public Integer getDeviceFingerprintMismatches() {
        return deviceFingerprintMismatches;
    }

    public Long getId() {
        return id;
    }

    public String getEmail() {
        return email;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public boolean isSuccess() {
        return success;
    }

    public Boolean getTrustedDevice() {
        return trustedDevice;
    }

    public Long getTrustedDeviceAgeSeconds() {
        return trustedDeviceAgeSeconds;
    }

    public Long getTrustedDeviceLastMfaAgeSeconds() {
        return trustedDeviceLastMfaAgeSeconds;
    }

    public Long getBehaviorDeviceId() {
        return behaviorDeviceId;
    }

    public LocalDateTime getBehaviorConfirmedAt() {
        return behaviorConfirmedAt;
    }

    public TrustStatus getTrustStatus() {
        return trustStatus;
    }

    public LocalDateTime getAttemptedAt() {
        return attemptedAt;
    }

    public void recordTypingRhythm(double[] features) {
        typingRhythm = features == null ? null : TypingRhythm.encode(features);
    }

    /** The login's typing rhythm features, or null when the password was not typed key by key. */
    public double[] getTypingRhythm() {
        return TypingRhythm.decode(typingRhythm);
    }

    public void recordNetwork(NetworkLocation location) {
        if (location == null) return;
        networkCountry = location.country();
        networkPlace = location.place();
        networkLatitude = location.latitude();
        networkLongitude = location.longitude();
        networkKind = location.kind();
    }

    /** The recorded network, or null when the login's location was unknown. */
    public NetworkLocation getNetwork() {
        return networkKind == null ? null
                : new NetworkLocation(networkCountry, networkPlace, networkLatitude, networkLongitude, networkKind);
    }

    public Boolean getTypoNearMiss() {
        return typoNearMiss;
    }

    public void recordTypoNearMiss(boolean nearMiss) {
        if (success) {
            throw new IllegalStateException("Only failed attempts have a typo check.");
        }
        this.typoNearMiss = nearMiss;
    }

    public void issueReportToken(String tokenHash) {
        this.reportTokenHash = tokenHash;
    }

    public LocalDateTime getReportedAt() {
        return reportedAt;
    }

    public void markReported(LocalDateTime at) {
        this.reportedAt = at;
    }

    public void markVerified() {
        if (!success || trustStatus != TrustStatus.UNVERIFIED) {
            throw new IllegalStateException(
                    "검증 가능한 로그인 기록이 아닙니다."
            );
        }

        this.trustStatus = TrustStatus.VERIFIED;
    }
}