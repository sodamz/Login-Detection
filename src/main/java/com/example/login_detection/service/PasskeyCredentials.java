package com.example.login_detection.service;

import com.example.login_detection.entity.PasskeyCredential;
import com.example.login_detection.repository.PasskeyCredentialRepository;
import org.springframework.security.web.webauthn.api.AuthenticatorTransport;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCose;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.stream.Collectors;

/** WebAuthn credential records backed by the passkey_credentials table. */
@Component
public class PasskeyCredentials implements UserCredentialRepository {
    private final PasskeyCredentialRepository credentials;

    public PasskeyCredentials(PasskeyCredentialRepository credentials) {
        this.credentials = credentials;
    }

    @Override
    @Transactional
    public void delete(Bytes credentialId) {
        credentials.deleteByCredentialId(credentialId.toBase64UrlString());
    }

    /** Called on registration and again after each sign-in, with the new signature count and last-used time. */
    @Override
    @Transactional
    public void save(CredentialRecord record) {
        String id = record.getCredentialId().toBase64UrlString();
        PasskeyCredential stored = credentials.findByCredentialId(id)
                .orElseGet(() -> new PasskeyCredential(id, record.getUserEntityUserId().toBase64UrlString()));
        String label = record.getLabel() == null || record.getLabel().isBlank() ? "패스키" : record.getLabel();
        stored.update(
                record.getPublicKey().getBytes(),
                bytes(record.getAttestationObject()),
                bytes(record.getAttestationClientDataJSON()),
                record.getSignatureCount(),
                record.isUvInitialized(),
                record.isBackupEligible(),
                record.isBackupState(),
                record.getTransports() == null ? "" : record.getTransports().stream()
                        .map(AuthenticatorTransport::getValue).collect(Collectors.joining(",")),
                label.length() > 64 ? label.substring(0, 64) : label,
                record.getCreated(),
                record.getLastUsed()
        );
        credentials.save(stored);
    }

    @Override
    @Transactional(readOnly = true)
    public CredentialRecord findByCredentialId(Bytes credentialId) {
        return credentials.findByCredentialId(credentialId.toBase64UrlString()).map(PasskeyCredentials::record)
                .orElse(null);
    }

    @Override
    @Transactional(readOnly = true)
    public List<CredentialRecord> findByUserId(Bytes userId) {
        return credentials.findByUserHandleOrderByCreatedAtAsc(userId.toBase64UrlString()).stream()
                .map(PasskeyCredentials::record).toList();
    }

    private static CredentialRecord record(PasskeyCredential stored) {
        var transports = new LinkedHashSet<AuthenticatorTransport>();
        if (stored.getTransports() != null && !stored.getTransports().isBlank()) {
            Arrays.stream(stored.getTransports().split(",")).map(AuthenticatorTransport::valueOf)
                    .forEach(transports::add);
        }
        return ImmutableCredentialRecord.builder()
                .credentialType(PublicKeyCredentialType.PUBLIC_KEY)
                .credentialId(Bytes.fromBase64(stored.getCredentialId()))
                .userEntityUserId(Bytes.fromBase64(stored.getUserHandle()))
                .publicKey(new ImmutablePublicKeyCose(stored.getPublicKeyCose()))
                .signatureCount(stored.getSignatureCount())
                .uvInitialized(stored.isUvInitialized())
                .backupEligible(stored.isBackupEligible())
                .backupState(stored.isBackupState())
                .transports(transports)
                .attestationObject(stored.getAttestationObject() == null ? null : new Bytes(stored.getAttestationObject()))
                .attestationClientDataJSON(stored.getAttestationClientDataJson() == null
                        ? null : new Bytes(stored.getAttestationClientDataJson()))
                .label(stored.getLabel())
                .created(stored.getCreatedAt())
                .lastUsed(stored.getLastUsedAt())
                .build();
    }

    private static byte[] bytes(Bytes value) {
        return value == null ? null : value.getBytes();
    }
}
