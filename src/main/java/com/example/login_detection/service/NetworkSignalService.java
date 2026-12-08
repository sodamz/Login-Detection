package com.example.login_detection.service;

import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.repository.LoginAttemptRepository;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Compares where a login comes from with where the account's confirmed logins came from.
 *
 * Four signals, each enough for an email step-up (never a block, never a risk-score increase):
 * a country never seen in a confirmed login; a place more than {@value #FAR_KM} km from every confirmed place;
 * a cloud-server or VPN network not seen before in that country; and travel from the latest confirmed login
 * faster than {@value #MAX_SPEED_KMH} km/h over more than {@value #MIN_TRAVEL_KM} km.
 * A login whose network is unknown or private, or an account without located confirmed logins, gets no signal.
 */
@Service
public class NetworkSignalService {
    static final double FAR_KM = 1000;
    static final double MIN_TRAVEL_KM = 500;
    static final double MAX_SPEED_KMH = 900;

    private final LoginAttemptRepository attempts;

    public NetworkSignalService(LoginAttemptRepository attempts) {
        this.attempts = attempts;
    }

    public record Assessment(NetworkLocation location, boolean newCountry, Double nearestKm, boolean anonymizing,
                             Double travelSpeedKmh, List<String> reasons) {
        static final Assessment UNKNOWN = new Assessment(null, false, null, false, null, List.of());

        public boolean stepUp() {
            return newCountry || far() || anonymizing || impossibleTravel();
        }

        public boolean far() {
            return nearestKm != null && nearestKm > FAR_KM;
        }

        public boolean impossibleTravel() {
            return travelSpeedKmh != null && travelSpeedKmh > MAX_SPEED_KMH;
        }
    }

    public Assessment assess(String email, Long attemptId) {
        LoginAttempt current = attempts.findByIdAndEmail(attemptId, email).orElse(null);
        if (current == null) return Assessment.UNKNOWN;
        var history = attempts
                .findTop50ByEmailAndBehaviorConfirmedAtIsNotNullAndIdLessThanOrderByAttemptedAtDescIdDesc(email, attemptId)
                .stream()
                .filter(attempt -> attempt.getReportedAt() == null)
                .toList();
        return assess(current.getNetwork(), current.getAttemptedAt(), history);
    }

    /** history: the account's confirmed logins before this one, newest first. */
    static Assessment assess(NetworkLocation here, LocalDateTime at, List<LoginAttempt> history) {
        if (here == null || !here.located()) return Assessment.UNKNOWN;
        var located = history.stream()
                .filter(attempt -> attempt.getNetwork() != null && attempt.getNetwork().located())
                .toList();
        if (located.isEmpty()) return new Assessment(here, false, null, false, null, List.of());

        var reasons = new ArrayList<String>();
        boolean newCountry = located.stream().noneMatch(a -> Objects.equals(a.getNetwork().country(), here.country()));
        if (newCountry) {
            reasons.add("인증된 로그인에서 본 적 없는 국가(" + here.country() + ", " + here.place() + ")에서 접속했습니다.");
        }

        double nearest = located.stream().mapToDouble(a -> a.getNetwork().distanceKm(here)).min().orElseThrow();
        if (nearest > FAR_KM) {
            reasons.add("평소 접속 위치에서 가장 가까운 곳도 약 " + km(nearest) + "km 떨어져 있습니다.");
        }

        boolean anonymizing = here.kind().anonymizing() && located.stream().noneMatch(a ->
                a.getNetwork().kind() == here.kind() && Objects.equals(a.getNetwork().country(), here.country()));
        if (anonymizing) {
            reasons.add("처음 보는 " + here.kind().label() + " 네트워크에서 접속했습니다. 실제 위치를 숨길 때 쓰입니다.");
        }

        LoginAttempt latest = located.get(0);
        double travelled = latest.getNetwork().distanceKm(here);
        Double speed = null;
        if (travelled > MIN_TRAVEL_KM && latest.getAttemptedAt() != null && at != null) {
            double hours = Math.max(Duration.between(latest.getAttemptedAt(), at).toSeconds(), 60) / 3600.0;
            speed = travelled / hours;
            if (speed > MAX_SPEED_KMH) {
                reasons.add("직전 인증 로그인(" + latest.getNetwork().place() + ") 후 " + duration(hours) + " 만에 약 "
                        + km(travelled) + "km를 이동해야 합니다(시속 약 " + km(speed) + "km). 실제로는 불가능한 이동입니다.");
            }
        }
        return new Assessment(here, newCountry, nearest, anonymizing, speed, List.copyOf(reasons));
    }

    private static String km(double value) {
        return String.format(Locale.ROOT, "%,d", Math.round(value));
    }

    private static String duration(double hours) {
        long minutes = Math.round(hours * 60);
        return minutes < 120 ? minutes + "분" : Math.round(hours) + "시간";
    }
}
