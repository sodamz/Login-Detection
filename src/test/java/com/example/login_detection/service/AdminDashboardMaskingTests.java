package com.example.login_detection.service;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class AdminDashboardMaskingTests {

    @Test
    void emailsKeepTwoLettersAndTheDomain() {
        assertEquals("mi***@example.com", AdminDashboardService.maskEmail("minji.kim@example.com"));
        assertEquals("a***@example.com", AdminDashboardService.maskEmail("a@example.com"));
        assertEquals("", AdminDashboardService.maskEmail(null));
    }

    @Test
    void ipAddressesKeepTheNetworkPartOnly() {
        assertEquals("203.0.*.*", AdminDashboardService.maskIp("203.0.113.7"));
        assertEquals("2001:db8:****", AdminDashboardService.maskIp("2001:db8:85a3::8a2e:370:7334"));
        assertEquals("***", AdminDashboardService.maskIp("not-an-ip"));
    }

    @Test
    void mlScoresAreShownAsAMultipleOfTheStepUpCutoff() {
        assertEquals(2.0, AdminDashboardService.cutoffRatio(0.006, 0.003), 1e-9);
        assertEquals(0.5, AdminDashboardService.cutoffRatio(0.0015, 0.003), 1e-9);
        assertNull(AdminDashboardService.cutoffRatio(null, 0.003), "no score, nothing to compare");
        assertNull(AdminDashboardService.cutoffRatio(0.2, null), "no cutoff: ML step-up off or unknown model");
        assertNull(AdminDashboardService.cutoffRatio(0.2, 0.0));
    }

    @Test
    void reasonsMapToTheSignalsThatRaisedThem() {
        var signals = AdminDashboardService.Signal.of(List.of(
                "검증된 과거 기록에 없는 IP입니다.",
                "신뢰 기기의 브라우저 특징 1개가 다르지만, ML 행동 분석상 평소와 비슷해 추가 인증하지 않습니다.",
                "처음 보는 VPN·프록시 네트워크에서 접속했습니다. 실제 위치를 숨길 때 쓰입니다."));
        assertEquals(List.of(AdminDashboardService.Signal.NEW_IP, AdminDashboardService.Signal.NETWORK), signals,
                "a waved-through fingerprint difference is not a signal that raised the risk");
    }
}
