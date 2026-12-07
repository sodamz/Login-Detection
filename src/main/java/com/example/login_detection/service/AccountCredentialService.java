package com.example.login_detection.service;

import com.example.login_detection.config.AccountPrincipal;
import com.example.login_detection.entity.PreviousAccountEmail;
import com.example.login_detection.entity.User;
import com.example.login_detection.repository.UserRepository;
import jakarta.persistence.EntityManager;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

@Service
public class AccountCredentialService {
    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final EntityManager records;

    public AccountCredentialService(UserRepository users, PasswordEncoder passwords, EntityManager records) {
        this.users = users;
        this.passwords = passwords;
        this.records = records;
    }

    @Transactional(readOnly = true)
    public boolean isEmailReservedForAnotherAccount(String email, Long accountId) {
        var previous = records.find(PreviousAccountEmail.class, email);
        return previous != null && !Objects.equals(previous.getAccountId(), accountId);
    }

    @Transactional(readOnly = true)
    public String prepareEmail(AccountPrincipal principal, String requestedEmail) {
        var user = requireCurrent(principal, users.findById(principal.accountId()));
        String email = requestedEmail.trim().toLowerCase(Locale.ROOT);
        validateEmailChange(user, email);
        return email;
    }

    public void validatePassword(String password) {
        if (password.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw error(HttpStatus.BAD_REQUEST, "비밀번호는 UTF-8 기준 72바이트 이하여야 합니다.");
        }
    }

    @Transactional
    public void changePassword(AccountPrincipal principal, String password) {
        var user = requireCurrent(principal, users.findLockedById(principal.accountId()));
        user.changePassword(passwords.encode(password));
        revokeTrustedDevices(user);
    }

    @Transactional
    public void changeEmail(AccountPrincipal principal, String newEmail) {
        var user = requireCurrent(principal, users.findLockedById(principal.accountId()));
        validateEmailChange(user, newEmail);
        String oldEmail = user.getEmail();

        if (records.find(PreviousAccountEmail.class, oldEmail) == null) {
            records.persist(new PreviousAccountEmail(oldEmail, user.getId()));
        }
        records.createQuery("UPDATE LoginAttempt a SET a.email = :newEmail WHERE a.email = :oldEmail")
                .setParameter("newEmail", newEmail)
                .setParameter("oldEmail", oldEmail)
                .executeUpdate();
        records.createQuery("UPDATE DetectionResult d SET d.email = :newEmail WHERE d.email = :oldEmail")
                .setParameter("newEmail", newEmail)
                .setParameter("oldEmail", oldEmail)
                .executeUpdate();
        revokeTrustedDevices(user);
        user.changeEmail(newEmail);

        try {
            users.saveAndFlush(user);
        } catch (DataIntegrityViolationException conflict) {
            throw error(HttpStatus.CONFLICT, "이미 사용 중인 이메일입니다.");
        }
    }

    private void revokeTrustedDevices(User user) {
        records.createQuery("""
                DELETE FROM TrustedDevice d
                WHERE d.email = :email OR d.email IN (
                    SELECT p.email FROM PreviousAccountEmail p WHERE p.accountId = :accountId
                )
                """)
                .setParameter("email", user.getEmail())
                .setParameter("accountId", user.getId())
                .executeUpdate();
    }

    private void validateEmailChange(User user, String email) {
        if (user.getEmail().equals(email)) {
            throw error(HttpStatus.BAD_REQUEST, "현재 이메일과 다른 주소를 입력하세요.");
        }
        if (users.existsByEmail(email) || isEmailReservedForAnotherAccount(email, user.getId())) {
            throw error(HttpStatus.CONFLICT, "이미 사용 중인 이메일입니다.");
        }
    }

    private static User requireCurrent(AccountPrincipal principal, Optional<User> user) {
        return user.filter(principal::isCurrent)
                .orElseThrow(() -> error(HttpStatus.UNAUTHORIZED, "다시 로그인하세요."));
    }

    private static ResponseStatusException error(HttpStatus status, String message) {
        return new ResponseStatusException(status, message);
    }
}
