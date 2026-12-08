package com.example.login_detection.repository;

import com.example.login_detection.entity.TrustedDevice;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface TrustedDeviceRepository extends JpaRepository<TrustedDevice, Long> {
    @Query("""
            SELECT device.id AS id, device.enrolledAt AS enrolledAt,
                   device.lastLoginEmailMfaAt AS lastLoginEmailMfaAt,
                   device.fingerprintBrowser AS fingerprintBrowser, device.fingerprintOs AS fingerprintOs,
                   device.fingerprintScreen AS fingerprintScreen, device.fingerprintTimeZone AS fingerprintTimeZone,
                   device.fingerprintLanguage AS fingerprintLanguage,
                   device.fingerprintKnownValues AS fingerprintKnownValues
            FROM TrustedDevice device
            WHERE device.email = :email AND device.tokenDigest = :digest AND device.expiresAt > :now
            """)
    Optional<ActiveDevice> findActiveDevice(
            @Param("email") String email, @Param("digest") String digest, @Param("now") Instant now
    );

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<TrustedDevice> findByEmailAndTokenDigestAndExpiresAtAfter(String email, String tokenDigest, Instant now);

    @Modifying
    @Query("DELETE FROM TrustedDevice device WHERE device.email = :email")
    int deleteAllByEmail(@Param("email") String email);

    @Modifying
    @Query("DELETE FROM TrustedDevice device WHERE device.expiresAt <= :now")
    void deleteExpired(@Param("now") Instant now);

    interface ActiveDevice {
        Long getId();

        Instant getEnrolledAt();

        Instant getLastLoginEmailMfaAt();

        String getFingerprintBrowser();

        String getFingerprintOs();

        String getFingerprintScreen();

        String getFingerprintTimeZone();

        String getFingerprintLanguage();

        String getFingerprintKnownValues();
    }
}
