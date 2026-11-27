package com.example.login_detection.controller;

import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.service.DetectionResultService;
import com.example.login_detection.service.RuleDetectionService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/detection")
public class RuleDetectionController {

    private final RuleDetectionService ruleDetectionService;
    private final DetectionResultService detectionResultService;

    public RuleDetectionController(
            RuleDetectionService ruleDetectionService,
            DetectionResultService detectionResultService
    ) {
        this.ruleDetectionService = ruleDetectionService;
        this.detectionResultService = detectionResultService;
    }

    // 조회만 수행
    @GetMapping("/latest")
    public RuleDetectionResponse latest(
            Authentication authentication
    ) {
        return ruleDetectionService.analyzeLatest(
                authentication.getName()
        );
    }

    // 최신 로그인 기록을 분석하고 결과 저장
    @PostMapping("/latest")
    public ResponseEntity<Map<String, Object>> saveLatest(
            Authentication authentication
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(detectionResultService.analyzeAndSaveLatest(
                        authentication.getName()
                ));
    }
}