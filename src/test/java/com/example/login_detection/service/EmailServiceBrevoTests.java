package com.example.login_detection.service;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/** With a Brevo API key, mail goes over HTTPS instead of SMTP (Render's free tier blocks the SMTP ports). */
class EmailServiceBrevoTests {

    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) server.stop(0);
    }

    @Test
    void apiKeySendsTheCodeThroughBrevoNotSmtp() throws Exception {
        var key = new AtomicReference<String>();
        var body = new AtomicReference<String>();
        URI url = start(201, key, body);
        JavaMailSender smtp = mock(JavaMailSender.class);

        new EmailService(smtp, "sender@example.test", " brevo-key ", url).sendVerificationCode("owner@example.test", "123456");

        assertEquals("brevo-key", key.get());
        JsonNode sent = JsonMapper.builder().build().readTree(body.get());
        assertEquals("sender@example.test", sent.path("sender").path("email").asString());
        assertEquals("owner@example.test", sent.path("to").get(0).path("email").asString());
        assertTrue(sent.path("textContent").asString().contains("123456"));
        verify(smtp, never()).send(any(SimpleMailMessage.class));
    }

    @Test
    void refusedRequestFailsLikeAnSmtpError() throws Exception {
        URI url = start(401, new AtomicReference<>(), new AtomicReference<>());
        var service = new EmailService(mock(JavaMailSender.class), "sender@example.test", "bad-key", url);

        assertThrows(MailSendException.class, () -> service.sendVerificationCode("owner@example.test", "123456"));
    }

    @Test
    void withoutApiKeyMailStillGoesThroughSmtp() {
        JavaMailSender smtp = mock(JavaMailSender.class);

        new EmailService(smtp, "sender@example.test", "", URI.create("http://127.0.0.1:1/unused"))
                .sendVerificationCode("owner@example.test", "123456");

        verify(smtp).send(any(SimpleMailMessage.class));
    }

    private URI start(int status, AtomicReference<String> key, AtomicReference<String> body) throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v3/smtp/email", exchange -> {
            key.set(exchange.getRequestHeaders().getFirst("api-key"));
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(status, -1);
            exchange.close();
        });
        server.start();
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/v3/smtp/email");
    }
}
