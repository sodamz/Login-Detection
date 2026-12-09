package com.example.login_detection.controller;

import com.example.login_detection.config.AdminAccess;
import com.example.login_detection.dto.AdminDashboardResponse;
import com.example.login_detection.service.AdminDashboardService;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/admin")
public class AdminDashboardController {

    private static final int MAX_WINDOW_HOURS = 24 * 7;

    private final AdminAccess adminAccess;
    private final AdminDashboardService dashboardService;

    public AdminDashboardController(AdminAccess adminAccess, AdminDashboardService dashboardService) {
        this.adminAccess = adminAccess;
        this.dashboardService = dashboardService;
    }

    @GetMapping("/dashboard")
    public ResponseEntity<?> dashboard(
            Authentication authentication,
            @RequestParam(defaultValue = "24") int hours
    ) {
        if (!adminAccess.isAdmin(authentication)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("message", "관리자만 볼 수 있어요."));
        }
        int window = Math.clamp(hours, 1, MAX_WINDOW_HOURS);
        AdminDashboardResponse body = dashboardService.dashboard(window);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
