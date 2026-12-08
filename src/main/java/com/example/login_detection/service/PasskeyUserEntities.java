package com.example.login_detection.service;

import com.example.login_detection.entity.User;
import com.example.login_detection.repository.UserRepository;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * WebAuthn user entities backed by the users table. The user handle is a random id stored on the account; the
 * WebAuthn "name" is the account's current email, which is also the Spring Security user name.
 */
@Component
public class PasskeyUserEntities implements PublicKeyCredentialUserEntityRepository {
    private final UserRepository users;

    public PasskeyUserEntities(UserRepository users) {
        this.users = users;
    }

    @Override
    @Transactional(readOnly = true)
    public PublicKeyCredentialUserEntity findById(Bytes id) {
        return users.findByPasskeyUserHandle(id.toBase64UrlString()).map(PasskeyUserEntities::entity).orElse(null);
    }

    @Override
    @Transactional(readOnly = true)
    public PublicKeyCredentialUserEntity findByUsername(String username) {
        return users.findByEmail(username)
                .filter(user -> user.getPasskeyUserHandle() != null)
                .map(PasskeyUserEntities::entity)
                .orElse(null);
    }

    @Override
    @Transactional
    public void save(PublicKeyCredentialUserEntity entity) {
        User user = users.findByEmail(entity.getName())
                .orElseThrow(() -> new IllegalStateException("No account for passkey user " + entity.getName()));
        if (user.getPasskeyUserHandle() == null) {
            user.assignPasskeyUserHandle(entity.getId().toBase64UrlString());
        }
    }

    @Override
    @Transactional
    public void delete(Bytes id) {
        users.findByPasskeyUserHandle(id.toBase64UrlString()).ifPresent(user -> user.assignPasskeyUserHandle(null));
    }

    static PublicKeyCredentialUserEntity entity(User user) {
        return ImmutablePublicKeyCredentialUserEntity.builder()
                .id(Bytes.fromBase64(user.getPasskeyUserHandle()))
                .name(user.getEmail())
                .displayName(user.getUsername())
                .build();
    }
}
