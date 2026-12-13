package com.example.login_detection.repository;

import com.example.login_detection.entity.LoginAttempt;
import org.springframework.data.jpa.repository.JpaRepository;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface LoginAttemptRepository
        extends JpaRepository<LoginAttempt, Long> {

    @Modifying
    @Transactional
    @Query("""
            UPDATE LoginAttempt a
            SET a.behaviorConfirmedAt = :confirmedAt,
                a.behaviorDeviceId = COALESCE(:deviceId, a.behaviorDeviceId)
            WHERE a.id = :attemptId AND a.email = :email AND a.success = true
              AND a.behaviorConfirmedAt IS NULL
            """)
    void confirmBehavior(
            @Param("email") String email,
            @Param("attemptId") Long attemptId,
            @Param("deviceId") Long deviceId,
            @Param("confirmedAt") LocalDateTime confirmedAt
    );

    @Query("""
            SELECT COUNT(DISTINCT a.email)
            FROM LoginAttempt a
            WHERE a.ipAddress = :ip AND a.success = false AND a.email <> :email
              AND a.attemptedAt >= :windowStart
              AND (a.attemptedAt < :attemptedAt OR (a.attemptedAt = :attemptedAt AND a.id < :attemptId))
              AND EXISTS (SELECT 1 FROM User registered WHERE registered.email = a.email)
            """)
    long countOtherAccountsWithFailures(
            @Param("email") String email,
            @Param("ip") String ip,
            @Param("windowStart") LocalDateTime windowStart,
            @Param("attemptedAt") LocalDateTime attemptedAt,
            @Param("attemptId") Long attemptId
    );

    List<LoginAttempt> findTop10ByEmailOrderByAttemptedAtDescIdDesc(String email);

    // Admin dashboard: every account's latest attempts, and failed passwords, within a time window.
    List<LoginAttempt> findTop40ByAttemptedAtGreaterThanEqualOrderByAttemptedAtDescIdDesc(LocalDateTime since);

    long countBySuccessFalseAndAttemptedAtGreaterThanEqual(LocalDateTime since);

    // Logins that reached full access, newest first: where the account owner usually connects from.
    List<LoginAttempt> findTop50ByEmailAndBehaviorConfirmedAtIsNotNullAndIdLessThanOrderByAttemptedAtDescIdDesc(
            String email, Long id);

    Optional<LoginAttempt> findByIdAndEmail(Long id, String email);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<LoginAttempt> findByReportTokenHash(String reportTokenHash);

    Optional<LoginAttempt> findFirstByEmailOrderByAttemptedAtDescIdDesc(
            String email
    );

    @Query("""
            SELECT a
            FROM LoginAttempt a
            WHERE a.email = :email
              AND (
                  a.attemptedAt < :attemptedAt
                  OR (
                      a.attemptedAt = :attemptedAt
                      AND a.id < :attemptId
                  )
              )
            ORDER BY a.attemptedAt DESC, a.id DESC
            """)
    List<LoginAttempt> findPreviousAttempts(
            @Param("email") String email,
            @Param("attemptedAt") LocalDateTime attemptedAt,
            @Param("attemptId") Long attemptId
    );
}