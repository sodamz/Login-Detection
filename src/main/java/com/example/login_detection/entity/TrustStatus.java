package com.example.login_detection.entity;

public enum TrustStatus {

    // 비밀번호 인증 결과만 있고, 추가 검증은 안 된 상태
    UNVERIFIED,

    // 추가 인증 등으로 검증된 상태
    VERIFIED,

    // 계정 탈취와 관련된 것으로 확인된 상태
    COMPROMISED
}