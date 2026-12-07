package com.example.login_detection.repository;

import com.example.login_detection.entity.LoginEmailVerificationFailure;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

public interface LoginEmailVerificationFailureRepository
        extends JpaRepository<LoginEmailVerificationFailure, Long> {
    @Transactional(readOnly = true)
    @Query("""
            select count(f)
            from LoginEmailVerificationFailure f
            where f.accountId = (select u.id from User u where u.email = :email)
              and f.failedAt >= :from and f.failedAt < :before
            """)
    long countBefore(@Param("email") String email, @Param("from") Instant from,
                     @Param("before") Instant before);
}
