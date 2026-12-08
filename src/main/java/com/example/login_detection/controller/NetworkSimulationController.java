package com.example.login_detection.controller;

import com.example.login_detection.service.NetworkLocator;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/** Demo only: the places the login screen may pretend to connect from when login.network.simulation is on. */
@RestController
@RequestMapping("/api/auth/network")
public class NetworkSimulationController {
    private final NetworkLocator locator;

    public NetworkSimulationController(NetworkLocator locator) {
        this.locator = locator;
    }

    @GetMapping("/simulation")
    public Map<String, Object> simulation() {
        if (!locator.simulationEnabled()) {
            return Map.of("enabled", false, "presets", List.of());
        }
        var presets = NetworkLocator.PRESETS.entrySet().stream()
                .map(entry -> Map.of(
                        "id", entry.getKey(),
                        "label", entry.getValue().place() + " · " + entry.getValue().kind().label()))
                .toList();
        return Map.of("enabled", true, "header", NetworkLocator.SIMULATION_HEADER, "presets", presets);
    }
}
