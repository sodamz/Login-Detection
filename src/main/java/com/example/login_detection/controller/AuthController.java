package com.example.login_detection.controller;

import com.example.login_detection.dto.SignupRequest;
import com.example.login_detection.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/signup")
    public ResponseEntity<Map<String, Object>> signup(
            @Valid @RequestBody SignupRequest request
    ) {
        Long userId = authService.signup(request);

        return ResponseEntity.status(HttpStatus.CREATED).body(
                Map.of(
                        "message", "회원가입이 완료되었습니다.",
                        "userId", userId
                )
        );
    }
}