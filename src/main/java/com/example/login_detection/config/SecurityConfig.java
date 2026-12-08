package com.example.login_detection.config;

import com.example.login_detection.dto.RuleDetectionResponse;
import com.example.login_detection.repository.UserRepository;
import com.example.login_detection.service.LoginAttemptService;
import com.example.login_detection.service.LoginNotificationService;
import com.example.login_detection.service.PasskeyService;
import com.example.login_detection.service.PasswordTypoChecker;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;

import java.io.IOException;
import java.util.List;
import java.util.Locale;

@Configuration
public class SecurityConfig {

    @Bean
    public UserDetailsService userDetailsService(
            UserRepository userRepository
    ) {
        return email -> {
            String normalizedEmail =
                    email.trim().toLowerCase(Locale.ROOT);

            var user = userRepository.findByEmail(normalizedEmail)
                    .orElseThrow(() ->
                            new UsernameNotFoundException(
                                    "사용자를 찾을 수 없습니다."
                            )
                    );

            // 비밀번호 확인만으로는 보호된 API에 접근할 수 없음
            return new AccountPrincipal(user);
        };
    }

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            LoginAttemptService loginAttemptService,
            UserRepository userRepository,
            LoginNotificationService loginNotificationService,
            PasskeyService passkeyService,
            PasswordTypoChecker passwordTypoChecker
    ) throws Exception {

        var contextRepository =
                new HttpSessionSecurityContextRepository();

        http
                .securityContext(context -> context
                        .securityContextRepository(contextRepository)
                )
                .addFilterAfter(new AccountSessionFilter(userRepository), SecurityContextHolderFilter.class)

                // CSRF 보호는 기본 설정대로 유지
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                HttpMethod.GET,
                                "/", "/index.html",
                                "/login-ui/styles.css", "/login-ui/app.js", "/login-ui/server-room.webp"
                        ).permitAll()

                        .requestMatchers(
                                HttpMethod.GET,
                                "/api/auth/csrf"
                        ).permitAll()

                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/auth/signup",
                                // "This wasn't me" link from a new-login notification; the link token is the credential.
                                "/api/auth/login-report"
                        ).permitAll()

                        .requestMatchers("/error").permitAll()

                        // 추가 인증 대기 상태에서도 상태 확인 가능
                        .requestMatchers(
                                HttpMethod.GET,
                                "/api/auth/status"
                        ).authenticated()

                        // 추가 인증 대기 중인 사용자만 발송·검증 가능
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/auth/email/send",
                                "/api/auth/email/verify",
                                "/api/auth/totp/verify",
                                "/api/auth/passkey/options",
                                "/api/auth/passkey/verify",
                                "/api/auth/passkey/recovery"
                        ).hasAuthority("MFA_PENDING")

                        // 첫 패스키(또는 복구 후 새 패스키) 등록 단계, 로그인 후 패스키 추가
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/auth/passkey/register/options",
                                "/api/auth/passkey/register"
                        ).hasAnyAuthority("PASSKEY_SETUP", "FULL_ACCESS")

                        // 나머지 API는 정식 접근 권한 필요
                        .anyRequest().hasAuthority("FULL_ACCESS")
                )

                .requestCache(cache -> cache.disable())

                .formLogin(form -> form
                        .loginProcessingUrl("/api/auth/login")
                        .usernameParameter("email")
                        .passwordParameter("password")

                        .successHandler((request, response, authentication) -> {
                            RuleDetectionResponse result =
                                    loginAttemptService.record(
                                            authentication.getName(),
                                            request,
                                            true
                                    );

                            if (result == null) {
                                clearSession(
                                        request,
                                        response,
                                        authentication
                                );

                                writeJson(
                                        response,
                                        503,
                                        """
                                        {"status":"ANALYSIS_ERROR","message":"보안 분석을 완료하지 못했습니다. 다시 시도하세요."}
                                        """
                                );
                                return;
                            }

                            switch (result.recommendedAction()) {
                                case "ALLOW", "REQUIRE_ADDITIONAL_AUTH" -> {
                                    boolean allow = result.recommendedAction().equals("ALLOW");
                                    Long accountId = authentication.getPrincipal() instanceof AccountPrincipal principal
                                            ? principal.accountId() : null;

                                    if (allow && result.notifyOwner()) {
                                        loginNotificationService.notifyOwner(
                                                authentication.getName(), result.attemptId(), request);
                                    }

                                    if (allow && !passkeyService.isRequired()) {
                                        saveAuthentication(
                                                request,
                                                response,
                                                authentication,
                                                "FULL_ACCESS",
                                                result.attemptId(),
                                                contextRepository
                                        );
                                        loginAttemptService.confirmSuccessfulLogin(
                                                authentication.getName(), result.attemptId(), null);

                                        writeJson(
                                                response,
                                                200,
                                                """
                                                {"status":"AUTHENTICATED","message":"로그인 완료"}
                                                """
                                        );
                                        return;
                                    }

                                    saveAuthentication(
                                            request,
                                            response,
                                            authentication,
                                            "MFA_PENDING",
                                            result.attemptId(),
                                            contextRepository
                                    );

                                    // Accounts with a passkey confirm with it; others use the authenticator app or an
                                    // emailed code. When passkeys are required, those then register one.
                                    String method = secondStep(accountId, passkeyService, userRepository);
                                    String message = switch (method) {
                                        case "PASSKEY" -> "패스키(Windows Hello) 확인이 필요합니다.";
                                        case "TOTP" -> "인증 앱 코드가 필요합니다.";
                                        default -> "이메일 추가 인증이 필요합니다.";
                                    };
                                    writeJson(
                                            response,
                                            202,
                                            "{\"status\":\"MFA_REQUIRED\",\"method\":\"" + method
                                                    + "\",\"passkeySetupRequired\":"
                                                    + (passkeyService.isRequired() && !method.equals("PASSKEY"))
                                                    + ",\"passkeyRequired\":" + passkeyService.isRequired()
                                                    + ",\"message\":\"" + message + "\"}"
                                    );
                                }

                                case "RESTRICT_ACCESS" -> {
                                    clearSession(
                                            request,
                                            response,
                                            authentication
                                    );

                                    writeJson(
                                            response,
                                            403,
                                            """
                                            {"status":"ACCESS_RESTRICTED","message":"위험한 로그인으로 판단되어 접근이 제한되었습니다."}
                                            """
                                    );
                                }

                                default -> {
                                    clearSession(
                                            request,
                                            response,
                                            authentication
                                    );

                                    writeJson(
                                            response,
                                            503,
                                            """
                                            {"status":"ANALYSIS_ERROR","message":"보안 판정 결과를 확인할 수 없습니다."}
                                            """
                                    );
                                }
                            }
                        })

                        .failureHandler((request, response, exception) -> {
                            String email = request.getParameter("email");
                            loginAttemptService.recordFailure(
                                    email,
                                    request,
                                    passwordTypoChecker.isNearMissTypo(email, request.getParameter("password"))
                            );

                            // 로그인 실패 시 기존 세션도 정리
                            clearSession(request, response, null);

                            writeJson(
                                    response,
                                    401,
                                    """
                                    {"message":"이메일 또는 비밀번호가 올바르지 않습니다."}
                                    """
                            );
                        })

                        .permitAll()
                )

                .logout(logout -> logout
                        .logoutUrl("/api/auth/logout")
                        .invalidateHttpSession(true)
                        .deleteCookies("JSESSIONID")

                        .logoutSuccessHandler(
                                (request, response, authentication) ->
                                        writeJson(
                                                response,
                                                200,
                                                """
                                                {"message":"로그아웃 완료"}
                                                """
                                        )
                        )
                )

                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(
                                (request, response, cause) ->
                                        writeJson(
                                                response,
                                                401,
                                                """
                                                {"message":"로그인이 필요합니다."}
                                                """
                                        )
                        )

                        .accessDeniedHandler(
                                (request, response, cause) ->
                                        writeJson(
                                                response,
                                                403,
                                                """
                                                {"message":"추가 인증, 접근 권한 또는 CSRF 토큰을 확인하세요."}
                                                """
                                        )
                        )
                );

        return http.build();
    }

    /** The login step a pending session must pass: PASSKEY, TOTP or EMAIL. Also used by the status endpoint. */
    public static String secondStep(Long accountId, PasskeyService passkeyService, UserRepository userRepository) {
        if (accountId == null) {
            return "EMAIL";
        }
        if (passkeyService.hasPasskey(accountId)) {
            return "PASSKEY";
        }
        boolean totp = userRepository.findById(accountId)
                .map(com.example.login_detection.entity.User::isTotpEnabled)
                .orElse(false);
        return totp ? "TOTP" : "EMAIL";
    }

    private static void saveAuthentication(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication original,
            String authority,
            Long attemptId,
            HttpSessionSecurityContextRepository repository
    ) {
        var updated = UsernamePasswordAuthenticationToken.authenticated(
                original.getPrincipal(),
                null,
                List.of(new SimpleGrantedAuthority(authority))
        );

        SecurityContext context =
                SecurityContextHolder.createEmptyContext();

        context.setAuthentication(updated);
        SecurityContextHolder.setContext(context);

        // 새 로그인마다 세션 ID 변경:
        // 이전 로그인에서 발급한 인증번호와 연결을 끊음
        request.getSession();
        request.changeSessionId();

        request.getSession().setAttribute(
                LoginAttemptService.SESSION_ATTEMPT_ID,
                attemptId
        );

        // 변경한 인증 정보를 세션에 저장
        repository.saveContext(context, request, response);
    }

    private static void clearSession(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication
    ) {
        new SecurityContextLogoutHandler()
                .logout(request, response, authentication);
    }

    private static void writeJson(
            HttpServletResponse response,
            int status,
            String body
    ) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(body);
    }
}