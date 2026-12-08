package com.aegismesh.backend.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;
    private final LoginRateLimiter rateLimiter;
    private final long expirationMs;

    public AuthController(
            AuthService authService,
            LoginRateLimiter rateLimiter,
            @Value("${app.jwt.expiration-ms:900000}") long expirationMs
    ) {
        this.authService = authService;
        this.rateLimiter = rateLimiter;
        this.expirationMs = expirationMs;
    }

    public record LoginRequest(
            @NotBlank @Size(max = 64) String username,
            @NotBlank @Size(max = 72) String password
    ) {
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest servletRequest
    ) {
        if (!rateLimiter.tryAcquire(servletRequest.getRemoteAddr())) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER,
                            Long.toString(rateLimiter.retryAfterSeconds()))
                    .body(Map.of("error", "Too many login attempts; try again later"));
        }
        AuthService.LoginResult result = authService.authenticate(
                request.username(), request.password());
        if (!result.authenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Invalid credentials"));
        }
        return ResponseEntity.ok(Map.of(
                "token", result.token(),
                "tokenType", "Bearer",
                "role", result.role(),
                "tenantId", result.tenantId() == null
                        ? com.aegismesh.backend.tenant.TenantContext.DEFAULT_TENANT
                        : result.tenantId(),
                "tenantName", result.tenantName() == null
                        ? com.aegismesh.backend.tenant.TenantContext.DEFAULT_TENANT
                        : result.tenantName(),
                "expiresInMs", expirationMs
        ));
    }
}
