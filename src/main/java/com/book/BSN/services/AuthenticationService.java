package com.book.BSN.services;

import com.book.BSN.dto.AuthenticationRequest;
import com.book.BSN.dto.AuthenticationResponse;
import com.book.BSN.dto.RegistrationRequest;
import com.book.BSN.entity.Token;
import com.book.BSN.entity.User;
import com.book.BSN.repository.RoleRepository;
import com.book.BSN.repository.TokenRepository;
import com.book.BSN.repository.UserRepository;
import com.book.BSN.security.JwtService;
import com.book.BSN.template.EmailTemplateName;
import jakarta.mail.MessagingException;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthenticationService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenRepository tokenRepository;
    private final EmailService emailService;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    @Value("${application.security.mailing.frontend.activation-url}")
    private String activationUrl;

    public void register(RegistrationRequest request) throws MessagingException {
        log.info(">>> Register request for email: {}", request.getEmail());

        var userRole = roleRepository.findByName("USER")
                .orElseThrow(() -> {
                    log.error("❌ ROLE USER not initialized in DB");
                    return new IllegalArgumentException("ROLE USER was not initialized");
                });

        var user = User.builder()
                .firstname(request.getFirstname())
                .lastname(request.getLastname())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .accountLocked(false)
                .enabled(false)
                .roles(List.of(userRole))
                .build();

        userRepository.save(user);
        log.info("✅ User saved with id={}, email={}", user.getId(), user.getEmail());

        sendValidationEmail(user);
        log.info("📧 Validation email sent to {}", user.getEmail());
    }

    private void sendValidationEmail(User user) throws MessagingException {
        log.info(">>> Preparing to send validation email to {}", user.getEmail());
        var newToken = generateAndSaveActivationToken(user);
        log.info("✅ New token [{}] generated for userId={}", newToken, user.getId());

        emailService.sendEmail(
                user.getEmail(),
                user.fullName(),
                EmailTemplateName.ACTIVATE_ACCOUNT,
                activationUrl,
                newToken,
                "Account activation"
        );
        log.info("📧 Activation email successfully sent to {}", user.getEmail());
    }

    private String generateAndSaveActivationToken(User user) {
        var generatedToken = generateActivationToken(6);
        log.info(">>> Generated raw activation token: [{}] for userId={}", generatedToken, user.getId());

        var token = Token.builder()
                .token(generatedToken)
                .createdAt(LocalDateTime.now())
                .expiresAt(LocalDateTime.now().plusMinutes(15))
                .user(user)
                .build();

        tokenRepository.save(token);
        log.info("💾 Token saved in DB: id={}, userId={}, expiresAt={}",
                token.getId(), user.getId(), token.getExpiresAt());

        return generatedToken;
    }

    private String generateActivationToken(int len) {
        String characters = "0123456789";
        StringBuilder codeBuilder = new StringBuilder();
        SecureRandom secureRandom = new SecureRandom();

        for (int i = 0; i < len; i++) {
            int randomIndex = secureRandom.nextInt(characters.length());
            codeBuilder.append(characters.charAt(randomIndex));
        }

        String token = codeBuilder.toString();
        log.debug("Generated activation token: [{}]", token); // debug-level, not info
        return token;
    }

    public AuthenticationResponse login(@Valid AuthenticationRequest request) {
        log.info(">>> Login attempt for email: {}", request.getEmail());

        var auth = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword())
        );

        var user = (User) auth.getPrincipal();
        log.info("✅ Authentication successful for userId={}, email={}", user.getId(), user.getEmail());

        var claims = new HashMap<String, Object>();
        claims.put("fullName", user.fullName());

        var jwtToken = jwtService.generateToken(claims, user);
        log.info("🔑 JWT token generated for userId={}", user.getId());

        return AuthenticationResponse.builder()
                .token(jwtToken)
                .build();
    }

    public void activateAccount(String token) throws MessagingException {
        log.info(">>> Entered activateAccount with token: [{}]", token);

        Token savedToken = tokenRepository.findByToken(token)
                .orElseThrow(() -> {
                    log.error("❌ No token found for [{}]", token);
                    return new RuntimeException("Invalid token");
                });
        log.info("✅ Token retrieved from DB: id={}, userId={}, expiresAt={}",
                savedToken.getId(),
                savedToken.getUser().getId(),
                savedToken.getExpiresAt());

        if (LocalDateTime.now().isAfter(savedToken.getExpiresAt())) {
            log.warn("⚠️ Token [{}] has expired at {}. Sending new token to userId={}",
                    token, savedToken.getExpiresAt(), savedToken.getUser().getId());
            sendValidationEmail(savedToken.getUser());
            throw new RuntimeException("Activation token has expired. A new token has been sent to the same email address");
        }

        var user = userRepository.findById(savedToken.getUser().getId())
                .orElseThrow(() -> {
                    log.error("❌ User not found with id={}", savedToken.getUser().getId());
                    return new RuntimeException("User not found");
                });
        log.info("✅ User retrieved: id={}, enabled={}", user.getId(), user.isEnabled());

        user.setEnabled(true);
        userRepository.save(user);
        log.info("💾 User enabled and saved: id={}", user.getId());

        savedToken.setValidatedAt(LocalDateTime.now());
        tokenRepository.save(savedToken);
        log.info("💾 Token validatedAt updated and saved: id={}, validatedAt={}",
                savedToken.getId(), savedToken.getValidatedAt());

        log.info("🎉 Account activation successful for userId={}", user.getId());
    }
}
