package com.example.login_detection.repository;

import com.example.login_detection.entity.TotpRecoveryCode;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface TotpRecoveryCodeRepository extends JpaRepository<TotpRecoveryCode, Long> {
    Optional<TotpRecoveryCode> findFirstByUserIdAndCodeHashAndUsedAtIsNull(Long userId, String codeHash);

    long countByUserIdAndUsedAtIsNull(Long userId);

    @Modifying
    @Query("DELETE FROM TotpRecoveryCode code WHERE code.userId = :userId")
    void deleteByUserId(@Param("userId") Long userId);
}
