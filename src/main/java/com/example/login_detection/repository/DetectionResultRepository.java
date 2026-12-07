package com.example.login_detection.repository;

import com.example.login_detection.entity.DetectionResult;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface DetectionResultRepository
        extends JpaRepository<DetectionResult, Long> {

    @Query("""
            SELECT d.attemptId AS attemptId, d.recommendedAction AS recommendedAction
            FROM DetectionResult d
            WHERE d.email = :email
              AND d.attemptId IN :attemptIds
              AND d.id = (
                  SELECT MIN(earlier.id)
                  FROM DetectionResult earlier
                  WHERE earlier.email = d.email AND earlier.attemptId = d.attemptId
              )
            """)
    List<RecordedAction> findFirstActions(
            @Param("email") String email,
            @Param("attemptIds") List<Long> attemptIds
    );

    interface RecordedAction {
        Long getAttemptId();

        String getRecommendedAction();
    }
}