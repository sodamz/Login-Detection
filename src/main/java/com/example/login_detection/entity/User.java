package com.example.login_detection.entity;

import jakarta.persistence.*;

import java.time.LocalDateTime;

@Entity
@Table(
        name = "users",
        uniqueConstraints = {
                @UniqueConstraint(
                        name = "uk_users_email",
                        columnNames = "email"
                )
        }
)
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 100)
    private String email;

    @Column(nullable = false, length = 50)
    private String username;

    @Column(nullable = false, length = 100)
    private String password;

    @Column(name = "security_revision")
    private Long securityRevision;

    // Seoul local time, like login_attempts.attempted_at. Typing rhythm is learned only from logins after it.
    @Column(name = "password_changed_at")
    private LocalDateTime passwordChangedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    // JPA 사용을 위한 기본 생성자
    protected User() {
    }

    // 회원가입할 때 사용하는 생성자
    public User(String email, String username, String password) {
        this.email = email;
        this.username = username;
        this.password = password;
    }

    // INSERT 직전에 회원가입 시간을 자동으로 저장
    @PrePersist
    public void prePersist() {
        this.createdAt = LocalDateTime.now();
    }

    public Long getId() {
        return id;
    }

    public String getEmail() {
        return email;
    }

    public String getUsername() {
        return username;
    }

    public String getPassword() {
        return password;
    }

    /** Null until the password is first changed. */
    public LocalDateTime getPasswordChangedAt() {
        return passwordChangedAt;
    }

    public long getSecurityRevision() {
        return securityRevision == null ? 0 : securityRevision;
    }

    public void changePassword(String passwordHash) {
        password = passwordHash;
        passwordChangedAt = LocalDateTime.now(java.time.ZoneId.of("Asia/Seoul"));
        securityRevision = getSecurityRevision() + 1;
    }

    public void changeEmail(String address) {
        email = address;
        securityRevision = getSecurityRevision() + 1;
    }

    /** Signs out every session of the account, e.g. after the owner reports a login that was not theirs. */
    public void endAllSessions() {
        securityRevision = getSecurityRevision() + 1;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }
}