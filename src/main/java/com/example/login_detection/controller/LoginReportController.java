package com.example.login_detection.controller;

import com.example.login_detection.service.LoginNotificationService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

/** Target of the "this wasn't me" link in new-login notifications. Needs no session: the link is the credential. */
@RestController
@RequestMapping("/api/auth")
public class LoginReportController {
    private final LoginNotificationService loginNotificationService;

    public LoginReportController(LoginNotificationService loginNotificationService) {
        this.loginNotificationService = loginNotificationService;
    }

    @PostMapping("/login-report")
    public Map<String, Object> report(@Valid @RequestBody Report report) {
        if (!loginNotificationService.report(report.token())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "링크가 만료되었거나 이미 사용되었습니다.");
        }
        return Map.of(
                "status", "LOGIN_REPORTED",
                "message", "모든 기기에서 로그아웃했습니다. 다시 로그인한 뒤 비밀번호를 바꿔 주세요."
        );
    }

    record Report(@NotBlank @Size(max = 100) String token) {
    }
}
