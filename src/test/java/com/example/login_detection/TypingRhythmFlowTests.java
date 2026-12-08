package com.example.login_detection;

import com.example.login_detection.ml.MlStepUpPolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.util.StringJoiner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * On a trusted browser with the right password, the way the password is typed decides too: after ten typed logins
 * the account knows its owner's rhythm, a very different rhythm asks for an email code, and so does a login with no
 * rhythm at all (a script or a paste) while the owner always typed.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TypingRhythmFlowTests extends AuthFlowSupport {

    @MockitoBean
    private MlStepUpPolicy mlPolicy;

    @BeforeEach
    void quietModel() {
        when(mlPolicy.requiresStepUp(any())).thenReturn(false);
        when(mlPolicy.notifiesOwner(any())).thenReturn(false);
    }

    /** The owner: quick, even typing with a little variation between logins. */
    private static String owner(int login) {
        return rhythm(95, 150, login);
    }

    private static String rhythm(int dwell, int flight, int login) {
        var dwells = new StringJoiner(",");
        var flights = new StringJoiner(",");
        for (int i = 0; i < PASSWORD.length(); i++) {
            dwells.add(String.valueOf(dwell + (i * 13 + login * 5) % 17));
            if (i > 0) flights.add(String.valueOf(flight + (i * 29 + login * 11) % 41));
        }
        return dwells + ";" + flights;
    }

    @Test
    void ownerRhythmPassesAndOthersStepUp() throws Exception {
        String address = "typing-flow@example.test";
        signup(address);
        typing = owner(0);
        var first = new MockHttpSession();
        assertEquals("MFA_REQUIRED", login(first, address).path("status").asString());
        device = verifyEmail(first, address).getCookie("TRUSTED_DEVICE");

        for (int login = 1; login < 10; login++) {
            typing = owner(login);
            assertEquals("AUTHENTICATED", status(address), "still learning, login " + login);
        }

        typing = owner(10);
        assertEquals("AUTHENTICATED", status(address), "the owner's usual rhythm");

        typing = rhythm(160, 320, 3);
        assertEquals("MFA_REQUIRED", status(address), "someone typing slowly and unevenly");

        typing = null;
        assertEquals("MFA_REQUIRED", status(address), "no rhythm after ten typed logins");

        typing = "1,2;3";
        assertEquals("MFA_REQUIRED", status(address), "a sample that does not match the password counts as none");
    }

    private String status(String address) throws Exception {
        return login(new MockHttpSession(), address).path("status").asString();
    }
}
