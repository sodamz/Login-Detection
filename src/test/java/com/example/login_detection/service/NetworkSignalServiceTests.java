package com.example.login_detection.service;

import com.example.login_detection.entity.LoginAttempt;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkSignalServiceTests {
    private static final LocalDateTime NOW = LocalDateTime.of(2026, 12, 8, 12, 0);

    private static NetworkLocation place(String id) {
        return NetworkLocator.PRESETS.get(id);
    }

    private static LoginAttempt confirmed(String id, LocalDateTime at) {
        var attempt = new LoginAttempt("a@example.test", "192.0.2.1", "UA", true, true, 1L, at, null, null, null);
        attempt.recordNetwork(place(id));
        return attempt;
    }

    @Test
    void usualPlaceHasNoSignal() {
        var result = NetworkSignalService.assess(place("seoul-mobile"), NOW,
                List.of(confirmed("seoul-home", NOW.minusHours(3))));
        assertFalse(result.stepUp(), result.reasons().toString());
        assertTrue(result.reasons().isEmpty());
    }

    @Test
    void domesticTripWithTimeToTravelIsFine() {
        var result = NetworkSignalService.assess(place("busan"), NOW,
                List.of(confirmed("seoul-home", NOW.minusHours(3))));
        assertFalse(result.stepUp(), result.reasons().toString());
    }

    @Test
    void newCountryIsFarAndNew() {
        var result = NetworkSignalService.assess(place("tokyo"), NOW,
                List.of(confirmed("seoul-home", NOW.minusDays(2))));
        assertTrue(result.newCountry());
        assertTrue(result.far());
        assertFalse(result.impossibleTravel(), "two days is enough to fly");
    }

    @Test
    void knownCountryTooSoonIsImpossibleTravel() {
        var result = NetworkSignalService.assess(place("seoul-home"), NOW, List.of(
                confirmed("tokyo", NOW.minusMinutes(20)), confirmed("seoul-home", NOW.minusDays(1))));
        assertFalse(result.newCountry());
        assertFalse(result.far());
        assertTrue(result.impossibleTravel(), result.reasons().toString());
    }

    @Test
    void unseenVpnStepsUpButAKnownOneDoesNot() {
        var history = List.of(confirmed("seoul-home", NOW.minusDays(1)));
        assertTrue(NetworkSignalService.assess(place("amsterdam-vpn"), NOW, history).anonymizing());
        var withVpn = List.of(confirmed("amsterdam-vpn", NOW.minusDays(1)), confirmed("seoul-home", NOW.minusDays(2)));
        var again = NetworkSignalService.assess(place("amsterdam-vpn"), NOW, withVpn);
        assertFalse(again.stepUp(), again.reasons().toString());
    }

    @Test
    void unknownNetworkOrNoLocatedHistoryGivesNoSignal() {
        assertFalse(NetworkSignalService.assess(null, NOW, List.of(confirmed("seoul-home", NOW))).stepUp());
        assertFalse(NetworkSignalService.assess(place("tokyo"), NOW, List.of()).stepUp());
    }
}
