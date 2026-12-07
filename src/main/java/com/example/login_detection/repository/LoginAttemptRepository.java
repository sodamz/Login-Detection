package com.example.login_detection.repository;

import com.example.login_detection.entity.LoginAttempt;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface LoginAttemptRepository
        extends JpaRepository<LoginAttempt, Long> {

    List<LoginAttempt> findTop10ByEmailOrderByAttemptedAtDescIdDesc(String email);

    Optional<LoginAttempt> findByIdAndEmail(Long id, String email);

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