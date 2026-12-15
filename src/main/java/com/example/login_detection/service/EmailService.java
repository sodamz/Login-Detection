package com.example.login_detection.service;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Sends the app's mail. By default through SMTP (spring.mail.*). When login.mail.brevo-api-key is set, mail goes
 * through Brevo's HTTPS API instead: hosts such as Render's free tier block the SMTP ports.
 */
@Service
public class EmailService {

    static final String BREVO_URL = "https://api.brevo.com/v3/smtp/email";

    private final JavaMailSender mailSender;
    private final String senderAddress;
    private final String brevoApiKey;
    private final URI brevoUrl;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private final JsonMapper json = JsonMapper.builder().build();

    @Autowired
    public EmailService(
            JavaMailSender mailSender,
            @Value("${spring.mail.username}") String senderAddress,
            @Value("${login.mail.brevo-api-key:}") String brevoApiKey
    ) {
        this(mailSender, senderAddress, brevoApiKey, URI.create(BREVO_URL));
    }

    EmailService(JavaMailSender mailSender, String senderAddress, String brevoApiKey, URI brevoUrl) {
        this.mailSender = mailSender;
        this.senderAddress = senderAddress;
        this.brevoApiKey = brevoApiKey == null ? "" : brevoApiKey.trim();
        this.brevoUrl = brevoUrl;
    }

    public void sendVerificationCode(String recipient, String code) {
        send(recipient, "[Login Detection] 추가 인증번호",
                "추가 인증번호: " + code + "\n\n"
                        + "유효시간은 5분입니다.\n"
                        + "본인이 요청한 경우에만 입력하세요.\n"
                        + "인증번호를 다른 사람에게 공유하지 마세요.");
    }

    public void sendAccountChangeCode(String recipient, String code, String purpose) {
        send(recipient, "[Login Detection] 계정 변경 인증번호",
                purpose + "\n인증번호: " + code + "\n\n"
                        + "유효시간은 5분입니다.\n"
                        + "본인이 요청한 경우에만 입력하고, 인증번호를 다른 사람에게 공유하지 마세요.");
    }

    public void sendSecurityChangeNotice(String recipient, String change, String when, String device, String reportLink) {
        send(recipient, "[Login Detection] 계정 보안 변경 알림",
                "계정에서 보안 설정이 바뀌었습니다.\n\n"
                        + "변경 내용: " + change + "\n"
                        + "시간: " + when + "\n"
                        + "기기: " + device + "\n\n"
                        + "본인이 한 일이라면 이 메일은 무시하세요.\n"
                        + (reportLink == null ? ""
                        : "\n본인이 아니라면 아래 링크를 열어 '내가 아니에요'를 누르세요.\n"
                        + "모든 기기에서 로그아웃되고, 신뢰한 기기도 모두 해제됩니다.\n"
                        + reportLink + "\n"));
    }

    public void sendNewLoginNotice(String recipient, String when, String address, String device, String reportLink) {
        send(recipient, "[Login Detection] 새 로그인 알림",
                "계정에 평소와 다른 패턴의 로그인이 있었습니다.\n\n"
                        + "시간: " + when + "\n"
                        + "IP 주소: " + address + "\n"
                        + "기기: " + device + "\n\n"
                        + "본인이 로그인했다면 이 메일은 무시하세요.\n\n"
                        + "본인이 아니라면 아래 링크를 열어 '내가 아니에요'를 누르세요.\n"
                        + "모든 기기에서 로그아웃되고, 신뢰한 기기도 모두 해제됩니다.\n"
                        + reportLink + "\n\n"
                        + "링크는 7일 동안 한 번만 쓸 수 있습니다. 그 뒤 다시 로그인해서 비밀번호를 바꿔 주세요.");
    }

    private void send(String recipient, String subject, String text) {
        if (!brevoApiKey.isEmpty()) {
            sendThroughBrevo(recipient, subject, text);
            return;
        }
        var message = new SimpleMailMessage();
        message.setFrom(senderAddress);
        message.setTo(recipient);
        message.setSubject(subject);
        message.setText(text);
        mailSender.send(message);
    }

    private void sendThroughBrevo(String recipient, String subject, String text) {
        String body = json.writeValueAsString(Map.of(
                "sender", Map.of("name", "Login Detection", "email", senderAddress),
                "to", List.of(Map.of("email", recipient)),
                "subject", subject,
                "textContent", text));
        HttpRequest request = HttpRequest.newBuilder(brevoUrl)
                .timeout(Duration.ofSeconds(15))
                .header("api-key", brevoApiKey)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() / 100 != 2) {
                throw new MailSendException("Brevo refused the mail: HTTP " + response.statusCode());
            }
        } catch (IOException exception) {
            throw new MailSendException("Brevo could not be reached", exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new MailSendException("Interrupted while sending mail", exception);
        }
    }
}
