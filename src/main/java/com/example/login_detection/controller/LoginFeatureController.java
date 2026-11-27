package com.example.login_detection.controller;

import com.example.login_detection.dto.LoginFeaturesResponse;
import com.example.login_detection.service.LoginFeatureService;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/login-features")
public class LoginFeatureController {

    private final LoginFeatureService loginFeatureService;

    public LoginFeatureController(
            LoginFeatureService loginFeatureService
    ) {
        this.loginFeatureService = loginFeatureService;
    }

    @GetMapping("/latest")
    public LoginFeaturesResponse latest(Authentication authentication) {
        return loginFeatureService.getLatestFeatures(
                authentication.getName()
        );
    }
}