package com.example.login_detection.service;

import com.example.login_detection.entity.PasskeyCredential;
import com.example.login_detection.entity.PasskeyRecoveryCode;
import com.example.login_detection.entity.User;
import com.example.login_detection.repository.PasskeyCredentialRepository;
import com.example.login_detection.repository.PasskeyRecoveryCodeRepository;
import com.example.login_detection.repository.UserRepository;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.AuthenticatorAssertionResponse;
import org.springframework.security.web.webauthn.api.AuthenticatorAttachment;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.AuthenticatorSelectionCriteria;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.ResidentKeyRequirement;
import org.springframework.security.web.webauthn.api.UserVerificationRequirement;
import org.springframework.security.web.webauthn.jackson.WebauthnJacksonModule;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialRequestOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Passkeys (WebAuthn) as the strongest second step. By default a login needs one only when the risk checks ask for a
 * second step; with {@code login.passkey.required} every login does. Only platform authenticators with user verification are
 * accepted, so on a Windows laptop the browser asks for the Windows Hello PIN (or face or fingerprint where present).
 * The private key never leaves the device, so a stolen password, a phished page on another origin or access to the
 * owner's mailbox is not enough to sign in.
 */
@Service
public class PasskeyService {
    static final String LOGIN_OPTIONS = "PASSKEY_LOGIN_OPTIONS";
    static final String REGISTRATION_OPTIONS = "PASSKEY_REGISTRATION_OPTIONS";
    static final String CONFIRMED_AT = "PASSKEY_CONFIRMED_AT";
    /** How long a passkey check in this session covers sensitive account changes. */
    static final Duration CONFIRMATION_WINDOW = Duration.ofMinutes(10);
    private static final int MAX_FAILURES = 5;
    private static final Duration FAILURE_WINDOW = Duration.ofMinutes(15);

    private final boolean required;
    private final Webauthn4JRelyingPartyOperations relyingParty;
    private final UserRepository users;
    private final PasskeyCredentialRepository credentials;
    private final PasskeyRecoveryCodeRepository recoveryCodes;
    private final TransactionTemplate transaction;
    private final JsonMapper json = JsonMapper.builder().addModule(new WebauthnJacksonModule()).build();
    private final SecureRandom random = new SecureRandom();
    private final Clock clock = Clock.systemUTC();

    // Like the other second factors, failure limits live on the application instance.
    private final Map<Long, Failures> failures = new HashMap<>();

    @Autowired
    public PasskeyService(
            PasskeyUserEntities userEntities,
            PasskeyCredentials userCredentials,
            UserRepository users,
            PasskeyCredentialRepository credentials,
            PasskeyRecoveryCodeRepository recoveryCodes,
            PlatformTransactionManager transactionManager,
            @Value("${login.webauthn.rp-id:localhost}") String rpId,
            @Value("${login.webauthn.rp-name:Login Detection}") String rpName,
            @Value("${login.webauthn.origins:http://localhost:8080}") String origins,
            @Value("${login.passkey.required:false}") boolean required
    ) {
        this.required = required;
        Set<String> allowedOrigins = new LinkedHashSet<>();
        Arrays.stream(origins.split(",")).map(String::trim).filter(origin -> !origin.isEmpty())
                .forEach(allowedOrigins::add);
        this.relyingParty = new Webauthn4JRelyingPartyOperations(
                userEntities, userCredentials,
                PublicKeyCredentialRpEntity.builder().id(rpId).name(rpName).build(),
                allowedOrigins
        );
        // This laptop's own authenticator (Windows Hello), and it must check the PIN or biometric every time.
        relyingParty.setCustomizeCreationOptions(options -> options
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                        .authenticatorAttachment(AuthenticatorAttachment.PLATFORM)
                        .residentKey(ResidentKeyRequirement.PREFERRED)
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .build())
                .timeout(Duration.ofMinutes(5)));
        relyingParty.setCustomizeRequestOptions(options -> options
                .userVerification(UserVerificationRequirement.REQUIRED)
                .timeout(Duration.ofMinutes(5)));
        this.users = users;
        this.credentials = credentials;
        this.recoveryCodes = recoveryCodes;
        this.transaction = new TransactionTemplate(transactionManager);
    }

    public record PasskeyView(String id, String label, Instant createdAt, Instant lastUsedAt) {
    }

    public record Status(List<PasskeyView> passkeys, long recoveryCodesLeft) {
    }

    /**
     * Whether every login must end with a passkey. Off by default: the risk checks (rules and ML) decide when a login
     * needs a second step, and accounts with a passkey then use it instead of an emailed code.
     */
    public boolean isRequired() {
        return required;
    }

    public boolean hasPasskey(Long accountId) {
        return users.findById(accountId)
                .map(User::getPasskeyUserHandle)
                .map(handle -> credentials.countByUserHandle(handle) > 0)
                .orElse(false);
    }

    public Status status(Long accountId) {
        String handle = users.findById(accountId).map(User::getPasskeyUserHandle).orElse(null);
        List<PasskeyView> passkeys = handle == null ? List.of()
                : credentials.findByUserHandleOrderByCreatedAtAsc(handle).stream()
                .map(passkey -> new PasskeyView(
                        passkey.getCredentialId(), passkey.getLabel(), passkey.getCreatedAt(), passkey.getLastUsedAt()))
                .toList();
        return new Status(passkeys, recoveryCodes.countByUserIdAndUsedAtIsNull(accountId));
    }

    /** Challenge for the login step. Only this account's passkeys are allowed. Returns the browser JSON. */
    public String loginOptions(Authentication authentication, HttpSession session) {
        PublicKeyCredentialRequestOptions options =
                relyingParty.createCredentialRequestOptions(new ImmutablePublicKeyCredentialRequestOptionsRequest(authentication));
        if (options.getAllowCredentials() == null || options.getAllowCredentials().isEmpty()) {
            throw error(HttpStatus.CONFLICT, "등록된 패스키가 없습니다.");
        }
        session.setAttribute(LOGIN_OPTIONS, options);
        return json.writeValueAsString(options);
    }

    /** Checks the signed challenge. Each challenge can be answered once. */
    public void verifyLogin(Long accountId, Authentication authentication, HttpSession session, String body) {
        checkFailures(accountId);
        Object stored = session.getAttribute(LOGIN_OPTIONS);
        session.removeAttribute(LOGIN_OPTIONS);
        if (!(stored instanceof PublicKeyCredentialRequestOptions options)) {
            throw error(HttpStatus.BAD_REQUEST, "패스키 확인을 처음부터 다시 시작하세요.");
        }
        PublicKeyCredential<AuthenticatorAssertionResponse> credential;
        try {
            credential = json.readValue(body, new TypeReference<>() { });
        } catch (JacksonException | IllegalArgumentException exception) {
            throw error(HttpStatus.BAD_REQUEST, "패스키 응답 형식이 올바르지 않습니다.");
        }
        PublicKeyCredentialUserEntity owner;
        try {
            owner = relyingParty.authenticate(new RelyingPartyAuthenticationRequest(options, credential));
        } catch (RuntimeException exception) {
            owner = null;
        }
        String handle = users.findById(accountId).map(User::getPasskeyUserHandle).orElse(null);
        if (owner == null || handle == null || !handle.equals(owner.getId().toBase64UrlString())
                || !owner.getName().equals(authentication.getName())) {
            fail(accountId, "패스키를 확인하지 못했습니다. 이 계정에 등록한 패스키로 다시 시도하세요.");
        }
        clearFailures(accountId);
    }

    /** Challenge for registering a passkey on this laptop. Returns the browser JSON. */
    public String registrationOptions(Authentication authentication, HttpSession session) {
        PublicKeyCredentialCreationOptions options = relyingParty.createPublicKeyCredentialCreationOptions(
                new ImmutablePublicKeyCredentialCreationOptionsRequest(authentication));
        session.setAttribute(REGISTRATION_OPTIONS, options);
        return json.writeValueAsString(options);
    }

    /**
     * Stores the new passkey. With {@code issueRecoveryCodes} (first passkey, or a new one after a recovery code)
     * the account gets a fresh set of recovery codes, returned here and shown only once.
     */
    public List<String> register(
            Long accountId, HttpSession session, String body, boolean issueRecoveryCodes
    ) {
        Object stored = session.getAttribute(REGISTRATION_OPTIONS);
        session.removeAttribute(REGISTRATION_OPTIONS);
        if (!(stored instanceof PublicKeyCredentialCreationOptions options)) {
            throw error(HttpStatus.BAD_REQUEST, "패스키 등록을 처음부터 다시 시작하세요.");
        }
        PublicKeyCredential<AuthenticatorAttestationResponse> credential;
        String label;
        try {
            JsonNode publicKey = json.readTree(body).path("publicKey");
            credential = json.readerFor(new TypeReference<PublicKeyCredential<AuthenticatorAttestationResponse>>() { })
                    .readValue(publicKey.path("credential"));
            label = publicKey.path("label").asString("").trim();
        } catch (JacksonException | IllegalArgumentException exception) {
            throw error(HttpStatus.BAD_REQUEST, "패스키 응답 형식이 올바르지 않습니다.");
        }
        if (label.isEmpty()) {
            label = "이 노트북";
        }
        try {
            relyingParty.registerCredential(new ImmutableRelyingPartyRegistrationRequest(
                    options, new RelyingPartyPublicKey(credential, label)));
        } catch (RuntimeException exception) {
            throw error(HttpStatus.BAD_REQUEST,
                    "패스키를 등록하지 못했습니다. Windows Hello PIN 확인을 마쳤는지 확인하세요.");
        }
        if (!issueRecoveryCodes) {
            return List.of();
        }
        return newRecoveryCodes(accountId);
    }

    /** Replaces the account's recovery codes. */
    public List<String> newRecoveryCodes(Long accountId) {
        List<String> codes = RecoveryCodes.generate(random);
        transaction.executeWithoutResult(status -> {
            recoveryCodes.deleteByUserId(accountId);
            for (String code : codes) {
                recoveryCodes.save(new PasskeyRecoveryCode(accountId, RecoveryCodes.hash(accountId, code)));
            }
        });
        return codes;
    }

    /** For a lost or broken laptop: an unused recovery code lets the pending login register a new passkey. */
    public void useRecoveryCode(Long accountId, String code) {
        checkFailures(accountId);
        String normalized = RecoveryCodes.normalize(code);
        Instant now = clock.instant();
        boolean accepted = normalized != null && Boolean.TRUE.equals(transaction.execute(status -> {
            var found = recoveryCodes.findFirstByUserIdAndCodeHashAndUsedAtIsNull(
                    accountId, RecoveryCodes.hash(accountId, normalized));
            found.ifPresent(recovery -> recovery.markUsed(now));
            return found.isPresent();
        }));
        if (!accepted) {
            fail(accountId, "복구 코드가 올바르지 않거나 이미 사용되었습니다.");
        }
        clearFailures(accountId);
    }

    /** Records that this session just used or created a passkey with the PIN check. */
    public void markConfirmed(HttpSession session) {
        session.setAttribute(CONFIRMED_AT, clock.instant());
    }

    /**
     * Sensitive account changes on an account with a passkey need a passkey check in this session within the last
     * ten minutes. A session that got in with the password alone (the risk checks saw nothing unusual) therefore
     * cannot change the password or email, remove passkeys or take new recovery codes. Answers 428 otherwise.
     */
    public void requireRecentConfirmation(Long accountId, HttpSession session) {
        if (!hasPasskey(accountId)) {
            return;
        }
        Object confirmedAt = session == null ? null : session.getAttribute(CONFIRMED_AT);
        if (confirmedAt instanceof Instant at && clock.instant().isBefore(at.plus(CONFIRMATION_WINDOW))) {
            return;
        }
        throw error(HttpStatus.PRECONDITION_REQUIRED, "계정 보안을 위해 패스키(Windows Hello)로 한 번 더 확인해 주세요.");
    }

    /** Removes one passkey; the last one stays, so the account can still sign in. */
    public void delete(Long accountId, String credentialId) {
        transaction.executeWithoutResult(status -> {
            User user = users.findLockedById(accountId)
                    .orElseThrow(() -> error(HttpStatus.UNAUTHORIZED, "다시 로그인하세요."));
            String handle = user.getPasskeyUserHandle();
            PasskeyCredential passkey = credentials.findByCredentialId(credentialId)
                    .filter(found -> found.getUserHandle().equals(handle))
                    .orElseThrow(() -> error(HttpStatus.NOT_FOUND, "패스키를 찾을 수 없습니다."));
            if (credentials.countByUserHandle(handle) <= 1) {
                throw error(HttpStatus.CONFLICT, "마지막 패스키는 삭제할 수 없습니다. 새 패스키를 먼저 등록하세요.");
            }
            credentials.delete(passkey);
            // A removed passkey may be on a lost laptop: sign out every other session too.
            user.endAllSessions();
        });
    }

    private synchronized void checkFailures(Long accountId) {
        Failures current = failures.get(accountId);
        if (current != null && !clock.instant().isBefore(current.windowEndsAt)) {
            failures.remove(accountId);
            return;
        }
        if (current != null && current.count >= MAX_FAILURES) {
            throw error(HttpStatus.TOO_MANY_REQUESTS, "인증 시도 횟수를 초과했습니다. 나중에 다시 시도하세요.");
        }
    }

    private synchronized void fail(Long accountId, String message) {
        Instant now = clock.instant();
        Failures current = failures.computeIfAbsent(accountId, ignored -> new Failures(now.plus(FAILURE_WINDOW)));
        current.count++;
        if (current.count >= MAX_FAILURES) {
            throw error(HttpStatus.TOO_MANY_REQUESTS, "5회 실패했습니다. 나중에 다시 시도하세요.");
        }
        throw error(HttpStatus.BAD_REQUEST, message);
    }

    private synchronized void clearFailures(Long accountId) {
        failures.remove(accountId);
    }

    private static ResponseStatusException error(HttpStatus status, String message) {
        return new ResponseStatusException(status, message);
    }

    private static final class Failures {
        private final Instant windowEndsAt;
        private int count;

        private Failures(Instant windowEndsAt) {
            this.windowEndsAt = windowEndsAt;
        }
    }
}
