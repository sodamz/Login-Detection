package com.example.login_detection.service;

import com.example.login_detection.dto.AdminDashboardResponse;
import com.example.login_detection.dto.AdminDashboardResponse.Attempt;
import com.example.login_detection.dto.AdminDashboardResponse.SignalCount;
import com.example.login_detection.dto.AdminDashboardResponse.Totals;
import com.example.login_detection.entity.DetectionResult;
import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.entity.TrustStatus;
import com.example.login_detection.ml.MlStepUpPolicy;
import com.example.login_detection.repository.DetectionResultRepository;
import com.example.login_detection.repository.LoginAttemptRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/** Builds the admin detection dashboard: what the rules decided, which signals fired, and the latest attempts. */
@Service
public class AdminDashboardService {

    private static final ZoneId SEOUL = ZoneId.of("Asia/Seoul");

    /**
     * The rule signals, told apart by the reason text RuleDetectionService, NetworkSignalService and
     * TypingRhythmPolicy write. Order is the display order.
     */
    enum Signal {
        FAILURES("연속 실패", "로그인 실패가"),
        GUESSING("오타 아닌 실패", "오타로 보기 어려운"),
        NO_HISTORY("인증 기록 부족", "검증된 과거 로그인 기록이 없습니다", "비교 자료가 부족"),
        NEW_IP("처음 보는 IP", "과거 기록에 없는 IP"),
        NEW_BROWSER("처음 보는 브라우저", "과거 기록에 없는 User-Agent"),
        UNTRUSTED_DEVICE("미등록 기기", "등록된 기기인지"),
        FINGERPRINT("기기 특징 변경", "브라우저 특징이 인증된 값과"),
        ML("ML 행동 분석", "ML 행동 분석 점수가"),
        NETWORK("위치·네트워크", "본 적 없는 국가", "평소 접속 위치에서", "네트워크에서 접속했습니다", "만에 약"),
        TYPING("입력 리듬", "입력 리듬"),
        YOUNG_ACCOUNT("신규 계정", "신규 계정 보호 기간");

        final String label;
        private final List<String> phrases;

        Signal(String label, String... phrases) {
            this.label = label;
            this.phrases = List.of(phrases);
        }

        boolean matches(String reason) {
            return phrases.stream().anyMatch(reason::contains);
        }

        static List<Signal> of(List<String> reasons) {
            return java.util.Arrays.stream(values())
                    .filter(signal -> reasons.stream().anyMatch(signal::matches))
                    .toList();
        }
    }

    private final LoginAttemptRepository attempts;
    private final DetectionResultRepository results;
    private final MlStepUpPolicy mlPolicy;

    public AdminDashboardService(LoginAttemptRepository attempts, DetectionResultRepository results,
                                 MlStepUpPolicy mlPolicy) {
        this.attempts = attempts;
        this.results = results;
        this.mlPolicy = mlPolicy;
    }

    @Transactional(readOnly = true)
    public AdminDashboardResponse dashboard(int windowHours) {
        LocalDateTime now = LocalDateTime.now(SEOUL);
        LocalDateTime since = now.minusHours(windowHours);

        List<DetectionResult> analyses = results.findFirstAnalysesSince(since);
        Map<Long, DetectionResult> byAttempt = analyses.stream()
                .collect(Collectors.toMap(DetectionResult::getAttemptId, Function.identity()));

        var stepUpIds = analyses.stream()
                .filter(result -> "REQUIRE_ADDITIONAL_AUTH".equals(result.getRecommendedAction()))
                .map(DetectionResult::getAttemptId)
                .toList();
        long stepUpVerified = attempts.findAllById(stepUpIds).stream()
                .filter(attempt -> attempt.getTrustStatus() == TrustStatus.VERIFIED)
                .count();

        var totals = new Totals(
                analyses.size(),
                count(analyses, "ALLOW"),
                stepUpIds.size(),
                count(analyses, "RESTRICT_ACCESS"),
                stepUpVerified,
                attempts.countBySuccessFalseAndAttemptedAtGreaterThanEqual(since)
        );

        Map<Signal, Long> fired = new LinkedHashMap<>();
        for (Signal signal : Signal.values()) fired.put(signal, 0L);
        for (DetectionResult result : analyses) {
            for (Signal signal : Signal.of(result.getReasons())) fired.merge(signal, 1L, Long::sum);
        }
        var signals = fired.entrySet().stream()
                .map(entry -> new SignalCount(entry.getKey().name(), entry.getKey().label, entry.getValue()))
                .toList();

        var recent = attempts.findTop40ByAttemptedAtGreaterThanEqualOrderByAttemptedAtDescIdDesc(since).stream()
                .map(attempt -> toAttempt(attempt, byAttempt.get(attempt.getId())))
                .toList();

        return new AdminDashboardResponse(
                now.atZone(SEOUL).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME),
                windowHours, totals, signals, recent);
    }

    private static long count(List<DetectionResult> analyses, String action) {
        return analyses.stream().filter(result -> action.equals(result.getRecommendedAction())).count();
    }

    private Attempt toAttempt(LoginAttempt attempt, DetectionResult result) {
        // byAttempt holds right-password logins only, so a wrong password shows no score or reasons.
        String decision;
        if (!attempt.isSuccess()) decision = "FAILED_PASSWORD";
        else if (result == null) decision = "UNKNOWN";
        else decision = result.getRecommendedAction();

        List<String> reasons = result == null ? null : result.getReasons();
        return new Attempt(
                attempt.getId(),
                attempt.getAttemptedAt().atZone(SEOUL).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME),
                maskEmail(attempt.getEmail()),
                maskIp(attempt.getIpAddress()),
                LoginHistoryService.place(attempt.getNetwork()),
                LoginHistoryService.browserName(attempt.getUserAgent()),
                decision,
                attempt.getTrustStatus() == TrustStatus.VERIFIED,
                result == null ? null : result.getRiskScore(),
                result == null ? null : result.getRiskLevel(),
                result == null ? null : result.getBehaviorMlScore(),
                result == null ? null : cutoffRatio(result.getBehaviorMlScore(),
                        mlPolicy.stepUpCutoff(result.getBehaviorMlModelVersion())),
                reasons == null ? List.of() : Signal.of(reasons).stream().map(signal -> signal.label).toList(),
                reasons
        );
    }

    /** The score as a multiple of the step-up cutoff; null when either is missing. */
    static Double cutoffRatio(Double score, Double cutoff) {
        if (score == null || cutoff == null || !(cutoff > 0)) return null;
        return score / cutoff;
    }

    /** "minji.kim@example.com" becomes "mi***@example.com": enough to tell demo accounts apart on screen. */
    static String maskEmail(String email) {
        if (email == null || email.isEmpty()) return "";
        int at = email.indexOf('@');
        String local = at < 0 ? email : email.substring(0, at);
        String domain = at < 0 ? "" : email.substring(at);
        String kept = local.substring(0, Math.min(2, local.length()));
        return kept + "***" + domain;
    }

    /** Keeps the network part only: 203.0.113.7 becomes 203.0.*.*, an IPv6 address its first two groups. */
    static String maskIp(String ip) {
        if (ip == null || ip.isEmpty()) return "";
        if (ip.contains(":")) {
            String[] groups = ip.split(":", -1);
            return groups[0] + ":" + (groups.length > 1 ? groups[1] : "") + ":****";
        }
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return "***";
        return parts[0] + "." + parts[1] + ".*.*";
    }
}
