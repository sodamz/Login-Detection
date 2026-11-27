package com.example.login_detection.ml;

import com.example.login_detection.dto.LoginFeaturesResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
public class LoginMlScorer {
    private static final Logger log = LoggerFactory.getLogger(LoginMlScorer.class);
    private static final String TRAINING_DATA = "synthetic-v1-8412130074220791819";
    private static final String MODEL_VERSION = "iforest-v1-" + TRAINING_DATA;

    public enum Status {
        SCORED, INSUFFICIENT_DATA, MODEL_UNAVAILABLE, SCORING_ERROR
    }

    public record Assessment(String modelVersion, Status status, Double score) {}

    private final IsolationForestModel model;

    public LoginMlScorer() {
        model = loadModel();
    }

    private IsolationForestModel loadModel() {
        var trainingFile = new ClassPathResource("ml/" + TRAINING_DATA + "/train.csv");
        try (var input = trainingFile.getInputStream()) {
            var rows = MlTrainingEvaluation.parse(input.readAllBytes(), "train");
            return MlTrainingEvaluation.fitTrainingRows(rows);
        } catch (IOException | RuntimeException exception) {
            log.error("ML 모델 초기화 실패. modelVersion={}", MODEL_VERSION, exception);
            return null;
        }
    }

    public Assessment assess(LoginFeaturesResponse features) {
        if (model == null) {
            return new Assessment(MODEL_VERSION, Status.MODEL_UNAVAILABLE, null);
        }

        try {
            var vector = LoginFeatureVector.from(features);
            if (vector.isEmpty()) {
                return new Assessment(MODEL_VERSION, Status.INSUFFICIENT_DATA, null);
            }
            return new Assessment(MODEL_VERSION, Status.SCORED, model.score(vector.get()));
        } catch (RuntimeException exception) {
            log.error("ML 점수 계산 실패. attemptId={}, 예외 유형={}",
                    features.attemptId(), exception.getClass().getSimpleName());
            return new Assessment(MODEL_VERSION, Status.SCORING_ERROR, null);
        }
    }
}
