package com.example.login_detection.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class EmailService {

    private final JavaMailSender mailSender;
    private final String senderAddress;

    public EmailService(
            JavaMailSender mailSender,
            @Value("${spring.mail.username}") String senderAddress
    ) {
        this.mailSender = mailSender;
        this.senderAddress = senderAddress;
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
        var message = new SimpleMailMessage();
        message.setFrom(senderAddress);
        message.setTo(recipient);
        message.setSubject(subject);
        message.setText(text);
        mailSender.send(message);
    }
}