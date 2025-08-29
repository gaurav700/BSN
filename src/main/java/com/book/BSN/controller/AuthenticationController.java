package com.book.BSN.controller;

import com.book.BSN.dto.ApiResponse;
import com.book.BSN.dto.AuthenticationRequest;
import com.book.BSN.dto.AuthenticationResponse;
import com.book.BSN.dto.RegistrationRequest;
import com.book.BSN.services.AuthenticationService;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.mail.MessagingException;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.*;

@RestController
@RequiredArgsConstructor
@RequestMapping("auth")
@Tag(name = "Authentication")
public class AuthenticationController {

    private final AuthenticationService authenticationService;

    @PostMapping("/register")
    public ResponseEntity<ApiResponse<String>> register(@RequestBody @Valid RegistrationRequest request)
            throws MessagingException {

        authenticationService.register(request);

        ApiResponse<String> response = new ApiResponse<>(
                true,
                "User registered successfully",
                request.getEmail()
        );

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse<AuthenticationResponse>> login(@RequestBody @Valid AuthenticationRequest request) {
        try {
            AuthenticationResponse authenticationResponse = authenticationService.login(request);

            ApiResponse<AuthenticationResponse> response = new ApiResponse<>(
                    true,
                    "Login successful",
                    authenticationResponse
            );

            return ResponseEntity.ok(response);

        } catch (AuthenticationException ex) {
            ApiResponse<AuthenticationResponse> response = new ApiResponse<>(
                    false,
                    "Invalid username or password",
                    null
            );
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(response);

        } catch (Exception ex) {
            ApiResponse<AuthenticationResponse> response = new ApiResponse<>(
                    false,
                    "Something went wrong",
                    null
            );
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    @GetMapping("/activate-account")
    public ResponseEntity<ApiResponse<String>> confirm(@RequestParam String token) {
        try {
            authenticationService.activateAccount(token);

            ApiResponse<String> response = new ApiResponse<>(
                    true,
                    "Account activated successfully",
                    null
            );

            return ResponseEntity.ok(response);

        } catch (Exception ex) {
            ApiResponse<String> response = new ApiResponse<>(
                    false,
                    "Invalid or expired activation token",
                    null
            );

            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);
        }
    }
}
