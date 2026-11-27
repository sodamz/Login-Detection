package com.example.login_detection.entity;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.ml.LoginMlScorer;
import jakarta.persistence.*;

import java.time.LocalDateTime;
import java.time.ZoneId;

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

    @Column(name = "analyzed_at", nullable = false, updatable = false)
    private LocalDateTime analyzedAt;

    @Column(name = "ml_model_version", length = 80)
    private String mlModelVersion;

    @Enumerated(EnumType.STRING)
    @Column(name = "ml_status", length = 30)
    private LoginMlScorer.Status mlStatus;

    @Column(name = "ml_score")
    private Double mlScore;

    protected DetectionResult() {
    }

    public DetectionResult(
            String email,
            RuleDetectionResponse result,
            LoginMlScorer.Assessment ml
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

        this.mlModelVersion = ml.modelVersion();
        this.mlStatus = ml.status();
        this.mlScore = ml.score();
        this.analyzedAt = LocalDateTime.now(ZoneId.of("Asia/Seoul"));
    }

    public Long getId() {
        return id;
    }

    public LocalDateTime getAnalyzedAt() {
        return analyzedAt;
    }
}