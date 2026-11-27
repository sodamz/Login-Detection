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
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(senderAddress);
        message.setTo(recipient);
        message.setSubject("[Login Detection] 추가 인증번호");
        message.setText(
                "추가 인증번호: " + code + "\n\n"
                        + "유효시간은 5분입니다.\n"
                        + "본인이 요청한 경우에만 입력하세요.\n"
                        + "인증번호를 다른 사람에게 공유하지 마세요."
        );

        mailSender.send(message);
    }
}