package com.example.login_detection.service;

import com.example.login_detection.dto.LoginHistoryResponse;
import com.example.login_detection.dto.LoginHistoryResponse.Attempt;
import com.example.login_detection.dto.LoginHistoryResponse.EmailVerification;
import com.example.login_detection.dto.LoginHistoryResponse.Outcome;
import com.example.login_detection.entity.LoginAttempt;
import com.example.login_detection.entity.TrustStatus;
import com.example.login_detection.repository.DetectionResultRepository;
import com.example.login_detection.repository.DetectionResultRepository.RecordedAction;
import com.example.login_detection.repository.LoginAttemptRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.stream.Collectors;

@Service
public class LoginHistoryService {

    private static final ZoneId SEOUL = ZoneId.of("Asia/Seoul");

    private final LoginAttemptRepository loginAttemptRepository;
    private final DetectionResultRepository detectionResultRepository;

    public LoginHistoryService(
            LoginAttemptRepository loginAttemptRepository,
            DetectionResultRepository detectionResultRepository
    ) {
        this.loginAttemptRepository = loginAttemptRepository;
        this.detectionResultRepository = detectionResultRepository;
    }

    @Transactional(readOnly = true)
    public LoginHistoryResponse getHistory(String email, Long currentAttemptId) {
        var recent = loginAttemptRepository.findTop10ByEmailOrderByAttemptedAtDescIdDesc(email);
        var all = new ArrayList<>(recent);
        if (currentAttemptId != null
                && recent.stream().noneMatch(attempt -> currentAttemptId.equals(attempt.getId()))) {
            loginAttemptRepository.findByIdAndEmail(currentAttemptId, email).ifPresent(all::add);
        }

        if (all.isEmpty()) {
            return new LoginHistoryResponse("AUTHENTICATED", null, List.of());
        }

        var ids = all.stream().map(LoginAttempt::getId).toList();
        var actions = detectionResultRepository.findFirstActions(email, ids).stream()
                .collect(Collectors.toMap(RecordedAction::getAttemptId, RecordedAction::getRecommendedAction));

        var entries = all.stream()
                .map(attempt -> toEntry(
                        attempt,
                        actions.get(attempt.getId()),
                        Objects.equals(attempt.getId(), currentAttemptId)
                ))
                .toList();
        var current = entries.stream()
                .filter(attempt -> attempt.attemptId().equals(currentAttemptId))
                .findFirst()
                .orElse(null);

        return new LoginHistoryResponse("AUTHENTICATED", current, entries.subList(0, recent.size()));
    }

    private Attempt toEntry(LoginAttempt attempt, String action, boolean currentSession) {
        String time = attempt.getAttemptedAt().atZone(SEOUL).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);
        var browser = browserName(attempt.getUserAgent());
        var id = attempt.getId();
        var network = place(attempt.getNetwork());

        if (!attempt.isSuccess()) {
            return new Attempt(id, time, browser, Outcome.FAILED, EmailVerification.NOT_APPLICABLE, network);
        }
        if (attempt.getTrustStatus() == TrustStatus.VERIFIED) {
            return new Attempt(id, time, browser, Outcome.AUTHENTICATED, EmailVerification.VERIFIED, network);
        }
        if ("ALLOW".equals(action)) {
            return new Attempt(id, time, browser, Outcome.AUTHENTICATED, EmailVerification.NOT_REQUIRED, network);
        }
        if (currentSession) {
            return new Attempt(id, time, browser, Outcome.AUTHENTICATED, EmailVerification.UNKNOWN, network);
        }
        if ("REQUIRE_ADDITIONAL_AUTH".equals(action)) {
            return new Attempt(id, time, browser, Outcome.MFA_REQUIRED, EmailVerification.REQUIRED, network);
        }
        if ("RESTRICT_ACCESS".equals(action)) {
            return new Attempt(id, time, browser, Outcome.ACCESS_RESTRICTED, EmailVerification.NOT_APPLICABLE, network);
        }

        return new Attempt(id, time, browser, Outcome.UNKNOWN, EmailVerification.UNKNOWN, network);
    }

    static String place(NetworkLocation network) {
        if (network == null) return null;
        return network.located() ? network.place() + " · " + network.kind().label() : network.kind().label();
    }

    static String browserName(String userAgent) {
        if (userAgent == null) return null;
        String agent = userAgent.toLowerCase(Locale.ROOT);
        if (agent.contains("edg/") || agent.contains("edge/") || agent.contains("edga/") || agent.contains("edgios/")) return "Edge";
        if (agent.contains("opr/") || agent.contains("opera/")) return "Opera";
        if (agent.contains("samsungbrowser/")) return "Samsung Internet";
        if (agent.contains("firefox/") || agent.contains("fxios/")) return "Firefox";
        if (agent.contains("chrome/") || agent.contains("crios/")) return "Chrome";
        if (agent.contains("safari/")) return "Safari";
        return null;
    }
}
