package com.example.login_detection.repository;

import com.example.login_detection.entity.DetectionResult;
import org.springframework.data.jpa.repository.JpaRepository;

public interface DetectionResultRepository
        extends JpaRepository<DetectionResult, Long> {
}