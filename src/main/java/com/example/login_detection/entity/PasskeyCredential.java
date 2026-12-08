package com.example.login_detection.entity;

import jakarta.persistence.*;

import java.time.Instant;

/** A registered passkey (WebAuthn credential). Only the public key is stored; the private key stays on the device. */
@Entity
@Table(
        name = "passkey_credentials",
        uniqueConstraints = @UniqueConstraint(name = "uk_passkey_credential_id", columnNames = "credential_id"),
        indexes = @Index(name = "idx_passkey_user_handle", columnList = "user_handle")
)
public class PasskeyCredential {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // base64url, as sent by the browser
    @Column(name = "credential_id", nullable = false, length = 1400)
    private String credentialId;

    @Column(name = "user_handle", nullable = false, length = 100)
    private String userHandle;

    @Lob
    @Column(name = "public_key_cose", nullable = false)
    private byte[] publicKeyCose;

    // Kept because webauthn4j rebuilds the authenticator from them on every sign-in.
    @Lob
    @Column(name = "attestation_object")
    private byte[] attestationObject;

    @Lob
    @Column(name = "attestation_client_data_json")
    private byte[] attestationClientDataJson;

    @Column(name = "signature_count", nullable = false)
    private long signatureCount;

    @Column(name = "uv_initialized", nullable = false)
    private boolean uvInitialized;

    @Column(name = "backup_eligible", nullable = false)
    private boolean backupEligible;

    @Column(name = "backup_state", nullable = false)
    private boolean backupState;

    // comma separated AuthenticatorTransport values
    @Column(name = "transports", length = 200)
    private String transports;

    @Column(name = "label", nullable = false, length = 64)
    private String label;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    protected PasskeyCredential() {
    }

    public PasskeyCredential(String credentialId, String userHandle) {
        this.credentialId = credentialId;
        this.userHandle = userHandle;
    }

    public void update(
            byte[] publicKeyCose, byte[] attestationObject, byte[] attestationClientDataJson, long signatureCount, boolean uvInitialized, boolean backupEligible,
            boolean backupState, String transports, String label, Instant createdAt, Instant lastUsedAt
    ) {
        this.publicKeyCose = publicKeyCose;
        this.attestationObject = attestationObject;
        this.attestationClientDataJson = attestationClientDataJson;
        this.signatureCount = signatureCount;
        this.uvInitialized = uvInitialized;
        this.backupEligible = backupEligible;
        this.backupState = backupState;
        this.transports = transports;
        this.label = label;
        this.createdAt = createdAt;
        this.lastUsedAt = lastUsedAt;
    }

    public Long getId() { return id; }
    public String getCredentialId() { return credentialId; }
    public String getUserHandle() { return userHandle; }
    public byte[] getPublicKeyCose() { return publicKeyCose; }
    public byte[] getAttestationObject() { return attestationObject; }
    public byte[] getAttestationClientDataJson() { return attestationClientDataJson; }
    public long getSignatureCount() { return signatureCount; }
    public boolean isUvInitialized() { return uvInitialized; }
    public boolean isBackupEligible() { return backupEligible; }
    public boolean isBackupState() { return backupState; }
    public String getTransports() { return transports; }
    public String getLabel() { return label; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
}
