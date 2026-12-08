package com.example.login_detection.repository;

import com.example.login_detection.entity.PasskeyCredential;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface PasskeyCredentialRepository extends JpaRepository<PasskeyCredential, Long> {
    Optional<PasskeyCredential> findByCredentialId(String credentialId);

    List<PasskeyCredential> findByUserHandleOrderByCreatedAtAsc(String userHandle);

    long countByUserHandle(String userHandle);

    void deleteByCredentialId(String credentialId);
}
