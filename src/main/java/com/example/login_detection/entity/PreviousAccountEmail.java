package com.example.login_detection.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

/** Keeps email-keyed historical data scoped to its original account after an address change. */
@Entity
@Table(name = "previous_account_emails", indexes = @Index(name = "idx_previous_email_account", columnList = "account_id"))
public class PreviousAccountEmail {
    @Id
    @Column(length = 100)
    private String email;

    @Column(name = "account_id", nullable = false)
    private Long accountId;

    protected PreviousAccountEmail() {
    }

    public PreviousAccountEmail(String email, Long accountId) {
        this.email = email;
        this.accountId = accountId;
    }

    public Long getAccountId() {
        return accountId;
    }
}
