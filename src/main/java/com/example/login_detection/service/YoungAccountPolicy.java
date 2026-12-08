package com.example.login_detection.service;

import com.example.login_detection.dto.LoginFeaturesResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Protection period for new accounts: while an account has fewer than {@value #CONFIRMED_LOGINS} confirmed logins,
 * a login from an IP address none of them used asks for an email code, even on a trusted device.
 *
 * Young accounts have too little history for the typing rhythm and the behaviour model to recognise someone who
 * copies the victim's country, browser and device. On the RBA data set (MlRbaEvaluation, simulated targeted attackers
 * in that worst case) this rule raises the share stopped from 41% to 96%; the cost is that owners of young accounts
 * also get a code whenever their IP changes, which put 8 points more of all logins there through a step-up.
 * Switch it off with login.young-account.new-ip-step-up=false where that cost is too high.
 */
@Component
public class YoungAccountPolicy {
    public static final int CONFIRMED_LOGINS = 10;

    private final boolean enabled;

    public YoungAccountPolicy(@Value("${login.young-account.new-ip-step-up:true}") boolean enabled) {
        this.enabled = enabled;
    }

    /** Null when switched off; otherwise whether this login is a young account's new IP. */
    public Boolean newIpOnYoungAccount(LoginFeaturesResponse features) {
        if (!enabled) return null;
        return features.hasVerifiedHistory() && Boolean.TRUE.equals(features.newIp())
                && features.verifiedHistoryCount() < CONFIRMED_LOGINS;
    }
}
