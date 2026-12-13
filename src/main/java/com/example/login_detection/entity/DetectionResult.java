package com.example.login_detection.entity;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.ml.LoginMlScorer;
import jakarta.persistence.*;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.List;

@Entity
@Table(
        name = "detection_results",
        indexes = {
                @Index(
                        name = "idx_detection_email_time",
                        columnList = "email, analyzed_at"
                ),
                @Index(
                        name = "idx_detection_attempt",
                        columnList = "attempt_id"
                )
        }
)
public class DetectionResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 100)
    private String email;

    @Column(name = "attempt_id", nullable = false)
    private Long attemptId;

    @Column(name = "rule_version", nullable = false, length = 30)
    private String ruleVersion;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Column(name = "risk_level", nullable = false, length = 30)
    private String riskLevel;

    @Column(name = "insufficient_data", nullable = false)
    private boolean insufficientData;

    @Column(name = "recommended_action", nullable = false, length = 50)
    private String recommendedAction;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String reasons;

    @Column(name = "attempted_at", nullable = false)
    private LocalDateTime attemptedAt;

    @Column(name = "failed_attempts_last_10_minutes", nullable = false)
    private long failedAttemptsLast10Minutes;

    @Column(name = "seconds_since_previous_attempt")
    private Long secondsSincePreviousAttempt;

    @Column(name = "verified_history_count", nullable = false)
    private long verifiedHistoryCount;

    @Column(name = "has_verified_history", nullable = false)
    private boolean hasVerifiedHistory;

    @Column(name = "new_ip")
    private Boolean newIp;

    @Column(name = "new_user_agent")
    private Boolean newUserAgent;

    @Column(name = "trusted_device")
    private Boolean trustedDevice;

    @Column(name = "behavior_history_count")
    private Integer behaviorHistoryCount;

    @Column(name = "hour_frequency")
    private Double hourFrequency;

    @Column(name = "device_frequency")
    private Double deviceFrequency;

    @Column(name = "device_hour_frequency")
    private Double deviceHourFrequency;

    @Column(name = "other_accounts_failed_same_ip")
    private Long otherAccountsFailedSameIp;

    @Column(name = "login_email_failures_last_30_minutes")
    private Long loginEmailFailuresLast30Minutes;

    @Column(name = "trusted_device_age_seconds")
    private Long trustedDeviceAgeSeconds;

    @Column(name = "trusted_device_last_mfa_age_seconds")
    private Long trustedDeviceLastMfaAgeSeconds;

    @Column(name = "analyzed_at", nullable = false, updatable = false)
    private LocalDateTime analyzedAt;

    @Column(name = "behavior_ml_model_version", length = 80)
    private String behaviorMlModelVersion;

    @Enumerated(EnumType.STRING)
    @Column(name = "behavior_ml_status", length = 30)
    private LoginMlScorer.Status behaviorMlStatus;

    @Column(name = "behavior_ml_score")
    private Double behaviorMlScore;

    protected DetectionResult() {
    }

    public DetectionResult(
            String email,
            RuleDetectionResponse result,
            LoginMlScorer.Assessment behaviorMl,
            Long otherAccountsFailedSameIp,
            Long loginEmailFailuresLast30Minutes,
            Long trustedDeviceAgeSeconds,
            Long trustedDeviceLastMfaAgeSeconds
    ) {
        LoginFeaturesResponse features = result.features();

        this.email = email;
        this.attemptId = result.attemptId();
        this.ruleVersion = result.ruleVersion();
        this.riskScore = result.riskScore();
        this.riskLevel = result.riskLevel();
        this.insufficientData = result.insufficientData();
        this.recommendedAction = result.recommendedAction();
        this.reasons = String.join("\n", result.reasons());

        this.attemptedAt = features.attemptedAt();
        this.failedAttemptsLast10Minutes =
                features.failedAttemptsLast10Minutes();
        this.secondsSincePreviousAttempt =
                features.secondsSincePreviousAttempt();
        this.verifiedHistoryCount = features.verifiedHistoryCount();
        this.hasVerifiedHistory = features.hasVerifiedHistory();
        this.newIp = features.newIp();
        this.newUserAgent = features.newUserAgent();
        this.trustedDevice = features.trustedDevice();
        this.otherAccountsFailedSameIp = otherAccountsFailedSameIp;
        this.loginEmailFailuresLast30Minutes = loginEmailFailuresLast30Minutes;
        this.trustedDeviceAgeSeconds = trustedDeviceAgeSeconds;
        this.trustedDeviceLastMfaAgeSeconds = trustedDeviceLastMfaAgeSeconds;
        var behavior = features.behavior();
        if (behavior != null) {
            this.behaviorHistoryCount = behavior.confirmedLoginCount();
            this.hourFrequency = behavior.hourFrequency();
            this.deviceFrequency = behavior.deviceFrequency();
            this.deviceHourFrequency = behavior.deviceHourFrequency();
        }

        this.behaviorMlModelVersion = behaviorMl.modelVersion();
        this.behaviorMlStatus = behaviorMl.status();
        this.behaviorMlScore = behaviorMl.score();
        this.analyzedAt = LocalDateTime.now(ZoneId.of("Asia/Seoul"));
    }

    public Long getId() {
        return id;
    }

    public LocalDateTime getAnalyzedAt() {
        return analyzedAt;
    }

    public Long getAttemptId() {
        return attemptId;
    }

    public String getEmail() {
        return email;
    }

    public String getRuleVersion() {
        return ruleVersion;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public String getRecommendedAction() {
        return recommendedAction;
    }

    public List<String> getReasons() {
        return reasons.isEmpty() ? List.of() : List.of(reasons.split("\n"));
    }

    public Double getBehaviorMlScore() {
        return behaviorMlScore;
    }

    public String getBehaviorMlModelVersion() {
        return behaviorMlModelVersion;
    }
}
