package com.example.login_detection.service;

import com.example.login_detection.service.NetworkLocation.Kind;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

class NetworkLocatorTests {
    private final NetworkLocator locator = new NetworkLocator(false, "");

    @Test
    void looksUpTheBundledDemoRanges() {
        assertEquals("JP", locator.locate("198.51.100.7").country());
        assertEquals(Kind.HOSTING, locator.locate("203.0.113.9").kind());
        assertEquals(Kind.VPN, locator.locate("203.0.113.200").kind());
        assertEquals("부산", locator.locate("2001:db8::1").place());
    }

    @Test
    void privateAddressesHaveNoLocation() {
        for (String address : new String[] {"127.0.0.1", "10.1.2.3", "192.168.0.10", "::1", "fd00::1"}) {
            assertEquals(Kind.PRIVATE, locator.locate(address).kind(), address);
            assertFalse(locator.locate(address).located(), address);
        }
    }

    @Test
    void unknownOrInvalidAddressesAreUnknown() {
        assertNull(locator.locate("8.8.8.8"));
        assertNull(locator.locate("example.com"), "never resolves host names");
        assertNull(locator.locate(""));
    }

    @Test
    void theDemoLocationHeaderOnlyCountsInSimulationMode() {
        var request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        request.addHeader(NetworkLocator.SIMULATION_HEADER, "tokyo");
        assertEquals(Kind.PRIVATE, locator.locate(request).kind());
        assertEquals("JP", new NetworkLocator(true, "").locate(request).country());
    }

    @Test
    void distancesAreGreatCircleKilometres() {
        var seoul = NetworkLocator.PRESETS.get("seoul-home");
        double tokyo = seoul.distanceKm(NetworkLocator.PRESETS.get("tokyo"));
        double busan = seoul.distanceKm(NetworkLocator.PRESETS.get("busan"));
        assertEquals(1160, tokyo, 30);
        assertEquals(325, busan, 15);
    }
}
