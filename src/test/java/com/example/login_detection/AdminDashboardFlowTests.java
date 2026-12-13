package com.example.login_detection;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import tools.jackson.databind.JsonNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** The detection dashboard is for listed admin accounts with full access only, and masks who logged in. */
@SpringBootTest(properties = "login.admin.emails=Dash-Admin@example.test, other@example.test")
@AutoConfigureMockMvc
class AdminDashboardFlowTests extends AuthFlowSupport {
    private static final String ADMIN = "dash-admin@example.test";
    private static final String MEMBER = "mb-member@example.test";

    @Test
    void adminSeesMaskedAttemptsDecisionsAndSignals() throws Exception {
        signup(ADMIN);
        signup(MEMBER);
        wrongPassword(MEMBER);

        var admin = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(admin, ADMIN).path("status").asString());
        assertEquals(403, dashboard(admin).getStatus(), "a pending step-up is not full access");
        assertEquals(200, verifyEmail(admin, ADMIN).getStatus());
        assertTrue(status(admin).path("admin").asBoolean());

        var response = dashboard(admin);
        assertEquals(200, response.getStatus(), response.getContentAsString());
        String raw = response.getContentAsString();
        assertFalse(raw.contains(ADMIN) || raw.contains(MEMBER), "full emails never leave the server");
        assertFalse(raw.contains("127.0.0.1"), "full IP addresses never leave the server");

        JsonNode dashboard = body(response);
        assertEquals(24, dashboard.path("windowHours").asInt());
        JsonNode totals = dashboard.path("totals");
        assertTrue(totals.path("stepUp").asLong() >= 1);
        assertTrue(totals.path("stepUpVerified").asLong() >= 1);
        assertTrue(totals.path("failedPasswords").asLong() >= 1);
        assertEquals(totals.path("analyzed").asLong(), totals.path("allowed").asLong()
                + totals.path("stepUp").asLong() + totals.path("restricted").asLong());

        JsonNode adminRow = row(dashboard, "da***@example.test");
        assertEquals("REQUIRE_ADDITIONAL_AUTH", adminRow.path("decision").asString());
        assertTrue(adminRow.path("emailVerified").asBoolean());
        assertEquals("127.0.*.*", adminRow.path("ipAddress").asString());
        assertTrue(strings(adminRow.path("signals")).contains("인증 기록 부족"), adminRow.toString());
        assertFalse(adminRow.path("reasons").isEmpty());

        for (JsonNode attempt : dashboard.path("recent")) {
            assertEquals(attempt.path("mlScore").isNull(), attempt.path("mlCutoffRatio").isNull(),
                    "every ML score comes with its multiple of the cutoff: " + attempt);
        }

        JsonNode failed = row(dashboard, "mb***@example.test");
        assertEquals("FAILED_PASSWORD", failed.path("decision").asString());
        assertTrue(failed.path("riskScore").isNull());

        JsonNode noHistory = null;
        for (JsonNode signal : dashboard.path("signals")) {
            if (signal.path("key").asString().equals("NO_HISTORY")) noHistory = signal;
        }
        assertTrue(noHistory != null && noHistory.path("count").asLong() >= 1);
    }

    @Test
    void membersNotListedAsAdminAreRefused() throws Exception {
        String address = "plain-member@example.test";
        signup(address);
        var session = new MockHttpSession();
        login(session, address);
        assertEquals(200, verifyEmail(session, address).getStatus());

        assertFalse(status(session).path("admin").asBoolean());
        assertEquals(403, dashboard(session).getStatus());
        assertEquals(401, dashboard(new MockHttpSession()).getStatus());
    }

    private MockHttpServletResponse dashboard(MockHttpSession session) throws Exception {
        return mvc.perform(browser(get("/api/admin/dashboard"), session)).andReturn().getResponse();
    }

    private void wrongPassword(String address) throws Exception {
        var session = new MockHttpSession();
        var response = mvc.perform(withCsrf(post("/api/auth/login"), session)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", address)
                        .param("password", "Totally-different-9"))
                .andReturn().getResponse();
        assertEquals(401, response.getStatus());
    }

    private static JsonNode row(JsonNode dashboard, String maskedEmail) {
        for (JsonNode attempt : dashboard.path("recent")) {
            if (attempt.path("email").asString().equals(maskedEmail)) return attempt;
        }
        throw new AssertionError("no attempt for " + maskedEmail + " in " + dashboard.path("recent"));
    }
}
