package com.example.login_detection;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A minimal software passkey for tests: one P-256 key, "none" attestation, and the JSON the browser client sends.
 * {@code userVerified} false imitates an authenticator that skipped the PIN.
 */
final class SoftAuthenticator {
    static final String ORIGIN = "http://localhost:8080";

    private final ObjectMapper json = new ObjectMapper();
    private final KeyPair keys;
    private final byte[] credentialId = new byte[32];
    private byte[] userHandle;
    private int signCount;
    boolean userVerified = true;

    SoftAuthenticator() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        keys = generator.generateKeyPair();
        new SecureRandom().nextBytes(credentialId);
    }

    String credentialIdBase64() {
        return b64(credentialId);
    }

    /** Answers registration options with a body for POST /api/auth/passkey/register. */
    String register(String optionsJson, String label) throws Exception {
        JsonNode options = json.readTree(optionsJson);
        userHandle = unb64(options.path("user").path("id").asString());
        byte[] clientData = clientData("webauthn.create", options.path("challenge").asString());
        byte[] authData = authData(options.path("rp").path("id").asString(), (byte) 0x40, attestedCredentialData());
        var credential = new LinkedHashMap<String, Object>();
        credential.put("id", b64(credentialId));
        credential.put("rawId", b64(credentialId));
        credential.put("response", Map.of(
                "attestationObject", b64(attestationObject(authData)),
                "clientDataJSON", b64(clientData),
                "transports", List.of("internal")));
        credential.put("type", "public-key");
        credential.put("clientExtensionResults", Map.of());
        credential.put("authenticatorAttachment", "platform");
        return json.writeValueAsString(Map.of("publicKey", Map.of("credential", credential, "label", label)));
    }

    /** Answers login options with a body for POST /api/auth/passkey/verify. */
    String authenticate(String optionsJson) throws Exception {
        JsonNode options = json.readTree(optionsJson);
        byte[] clientData = clientData("webauthn.get", options.path("challenge").asString());
        byte[] authData = authData(options.path("rpId").asString(), (byte) 0, new byte[0]);
        var signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(keys.getPrivate());
        signer.update(authData);
        signer.update(sha256(clientData));
        var response = new LinkedHashMap<String, Object>();
        response.put("authenticatorData", b64(authData));
        response.put("clientDataJSON", b64(clientData));
        response.put("signature", b64(signer.sign()));
        response.put("userHandle", b64(userHandle));
        var credential = new LinkedHashMap<String, Object>();
        credential.put("id", b64(credentialId));
        credential.put("rawId", b64(credentialId));
        credential.put("response", response);
        credential.put("type", "public-key");
        credential.put("clientExtensionResults", Map.of());
        credential.put("authenticatorAttachment", "platform");
        return json.writeValueAsString(credential);
    }

    private byte[] clientData(String type, String challenge) {
        return ("{\"type\":\"" + type + "\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + ORIGIN
                + "\",\"crossOrigin\":false}").getBytes(StandardCharsets.UTF_8);
    }

    private byte[] authData(String rpId, byte extraFlags, byte[] attested) throws Exception {
        byte flags = (byte) (0x01 | (userVerified ? 0x04 : 0) | extraFlags);
        signCount++;
        return ByteBuffer.allocate(37 + attested.length)
                .put(sha256(rpId.getBytes(StandardCharsets.UTF_8)))
                .put(flags)
                .putInt(signCount)
                .put(attested)
                .array();
    }

    private byte[] attestedCredentialData() {
        ECPublicKey key = (ECPublicKey) keys.getPublic();
        var out = new ByteArrayOutputStream();
        out.writeBytes(new byte[16]); // AAGUID
        out.write(credentialId.length >> 8);
        out.write(credentialId.length);
        out.writeBytes(credentialId);
        // COSE_Key {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
        out.writeBytes(new byte[]{(byte) 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20});
        out.writeBytes(coordinate(key.getW().getAffineX()));
        out.writeBytes(new byte[]{0x22, 0x58, 0x20});
        out.writeBytes(coordinate(key.getW().getAffineY()));
        return out.toByteArray();
    }

    /** CBOR {"fmt": "none", "attStmt": {}, "authData": bytes} */
    private static byte[] attestationObject(byte[] authData) {
        var out = new ByteArrayOutputStream();
        out.write(0xa3);
        text(out, "fmt");
        text(out, "none");
        text(out, "attStmt");
        out.write(0xa0);
        text(out, "authData");
        out.write(0x59);
        out.write(authData.length >> 8);
        out.write(authData.length);
        out.writeBytes(authData);
        return out.toByteArray();
    }

    private static void text(ByteArrayOutputStream out, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.write(0x60 | bytes.length);
        out.writeBytes(bytes);
    }

    private static byte[] coordinate(BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length == 32) return raw;
        if (raw.length > 32) return Arrays.copyOfRange(raw, raw.length - 32, raw.length);
        byte[] padded = new byte[32];
        System.arraycopy(raw, 0, padded, 32 - raw.length, raw.length);
        return padded;
    }

    private static byte[] sha256(byte[] value) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(value);
    }

    private static String b64(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static byte[] unb64(String value) {
        return Base64.getUrlDecoder().decode(value);
    }
}
