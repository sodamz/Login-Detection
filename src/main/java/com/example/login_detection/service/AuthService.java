package com.example.login_detection.service;

import com.example.login_detection.dto.SignupRequest;
import com.example.login_detection.entity.User;
import com.example.login_detection.repository.UserRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AccountCredentialService accountCredentialService;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            AccountCredentialService accountCredentialService
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.accountCredentialService = accountCredentialService;
    }

    @Transactional
    public Long signup(SignupRequest request) {
        String email = request.email().trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByEmail(email)
                || accountCredentialService.isEmailReservedForAnotherAccount(email, null)) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "이미 가입된 이메일입니다."
            );
        }

        if (request.password().getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "비밀번호는 UTF-8 기준 72바이트 이하여야 합니다."
            );
        }

        String encodedPassword = passwordEncoder.encode(request.password());

        User user = new User(
                email,
                request.username().trim(),
                encodedPassword
        );

        try {
            return userRepository.saveAndFlush(user).getId();
        } catch (DataIntegrityViolationException e) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "가입 정보가 중복되거나 저장 조건에 맞지 않습니다."
            );
        }
    }
}