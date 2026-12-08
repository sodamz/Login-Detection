package com.example.login_detection.service;

import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.repository.LoginAttemptRepository;
import com.example.login_detection.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Compares how the password was typed with the account's own confirmed logins since the last password change.
 *
 * Needs {@value #EARLY_HISTORY} typed confirmed logins (a cutoff per history size below {@value #MIN_HISTORY});
 * uses the newest {@value #HISTORY}. A typed login whose
 * {@link TypingRhythm#score} exceeds {@link #CUTOFF} asks for an email code. So does a login without a usable sample (pasted, autofilled,
 * or sent by a script) when the newest {@value #MIN_HISTORY} confirmed logins were all typed: someone who switches
 * to a password manager confirms by email once, and that confirmed login ends the streak.
 */
@Service
public class TypingRhythmPolicy {
    public static final int MIN_HISTORY = 10;
    /** With EARLY_HISTORY to MIN_HISTORY - 1 typed logins the rhythm is judged against {@link #EARLY_CUTOFFS}. */
    public static final int EARLY_HISTORY = 5;
    public static final int HISTORY = 20;
    /**
     * Calibrated on real typists (MlCmuKeystrokeEvaluation.calibrate, CMU keystroke benchmark): about 5% of an
     * owner's logins on a later day score above it. TypingRhythmPolicyTests checks it when the data is available.
     */
    public static final double CUTOFF = 4.2962180396118660;
    /**
     * Cutoffs for EARLY_HISTORY, EARLY_HISTORY + 1, ... typed logins (MlCmuKeystrokeEvaluation.calibrateEarly): also
     * about 5% of an owner's later logins score above them. Fewer samples catch fewer attackers (41-63% of people
     * who just learned the password, against 78% from MIN_HISTORY) but cost owners no more.
     */
    static final double[] EARLY_CUTOFFS = {
            5.5032344150289520, 6.0492226136917190, 5.5504322227375030, 5.0382804866678530, 4.9560760412402916};

    private final LoginAttemptRepository attempts;
    private final UserRepository users;
    private final boolean enabled;

    public TypingRhythmPolicy(
            LoginAttemptRepository attempts, UserRepository users,
            @Value("${login.typing.enabled:true}") boolean enabled
    ) {
        this.attempts = attempts;
        this.users = users;
        this.enabled = enabled;
    }

    public enum Status { LEARNING, USUAL, UNUSUAL, MISSING_AFTER_STREAK, NOT_TYPED }

    public record Assessment(Status status, Double distance, int samples, List<String> reasons) {
        public boolean stepUp() {
            return status == Status.UNUSUAL || status == Status.MISSING_AFTER_STREAK;
        }
    }

    /** Null when switched off or the attempt is unknown. */
    public Assessment assess(String email, Long attemptId) {
        if (!enabled) return null;
        LoginAttempt current = attempts.findByIdAndEmail(attemptId, email).orElse(null);
        if (current == null) return null;
        LocalDateTime since = users.findByEmail(email).map(user -> user.getPasswordChangedAt()).orElse(null);
        var confirmed = attempts
                .findTop50ByEmailAndBehaviorConfirmedAtIsNotNullAndIdLessThanOrderByAttemptedAtDescIdDesc(email, attemptId)
                .stream()
                .filter(attempt -> attempt.getReportedAt() == null)
                .filter(attempt -> since == null || attempt.getAttemptedAt().isAfter(since))
                .map(LoginAttempt::getTypingRhythm)
                .toList();
        return assess(current.getTypingRhythm(), confirmed);
    }

    /** The cutoff for a history of this many typed logins (at least EARLY_HISTORY). */
    static double cutoff(int samples) {
        return samples >= MIN_HISTORY ? CUTOFF : EARLY_CUTOFFS[samples - EARLY_HISTORY];
    }

    /** confirmed: the typing features of earlier confirmed logins, newest first (null where not typed). */
    static Assessment assess(double[] sample, List<double[]> confirmed) {
        var typed = confirmed.stream().filter(Objects::nonNull).limit(HISTORY).toList();
        if (sample == null) {
            boolean streak = confirmed.size() >= MIN_HISTORY
                    && confirmed.stream().limit(MIN_HISTORY).allMatch(Objects::nonNull);
            return streak
                    ? new Assessment(Status.MISSING_AFTER_STREAK, null, typed.size(), List.of(
                            "최근 인증된 로그인은 모두 비밀번호를 직접 입력했지만, 이번에는 입력 리듬이 없습니다(붙여넣기·자동 입력·스크립트)."))
                    : new Assessment(Status.NOT_TYPED, null, typed.size(), List.of());
        }
        if (typed.size() < EARLY_HISTORY) {
            return new Assessment(Status.LEARNING, null, typed.size(), List.of());
        }
        double cutoff = cutoff(typed.size());
        double distance = TypingRhythm.score(sample, new ArrayList<>(typed));
        if (distance > cutoff) {
            return new Assessment(Status.UNUSUAL, distance, typed.size(), List.of(
                    "비밀번호 입력 리듬이 이 계정의 평소 입력과 다릅니다(점수 " + TypingRhythm.format(distance)
                            + ", 기준 " + TypingRhythm.format(cutoff) + ")."));
        }
        return new Assessment(Status.USUAL, distance, typed.size(), List.of());
    }
}
