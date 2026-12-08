package com.aegismesh.backend.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);

    private final SecretKey key;
    private final long expirationMs;

    public JwtService(
            @Value("${app.jwt.secret:}") String secret,
            @Value("${app.jwt.expiration-ms:900000}") long expirationMs
    ) {
        if (expirationMs < 1) {
            throw new IllegalArgumentException("JWT expiration must be positive");
        }
        this.expirationMs = expirationMs;
        if (secret == null || secret.isBlank()) {
            // Ephemeral secret: service still runs, tokens die on restart.
            byte[] random = new byte[32];
            new java.security.SecureRandom().nextBytes(random);
            this.key = Keys.hmacShaKeyFor(random);
            log.warn("JWT_SECRET is not set; using an ephemeral signing key. "
                    + "Tokens will be invalid after restart.");
        } else {
            byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
            if (bytes.length < 32) {
                throw new IllegalStateException(
                        "JWT_SECRET must be at least 32 bytes (256 bits)");
            }
            this.key = Keys.hmacShaKeyFor(bytes);
        }
    }

    public String generateToken(String subject) {
        return generateToken(subject, "USER", com.aegismesh.backend.tenant.TenantContext.DEFAULT_TENANT);
    }

    public String generateToken(String subject, String role) {
        return generateToken(subject, role,
                com.aegismesh.backend.tenant.TenantContext.DEFAULT_TENANT);
    }

    public String generateToken(String subject, String role, String tenantId) {
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(subject)
                .claim("role", role)
                .claim("tenantId", tenantId)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusMillis(expirationMs)))
                .signWith(key)
                .compact();
    }

    public String extractSubject(String token) {
        return parseClaims(token).getSubject();
    }

    public String extractRole(String token) {
        String role = parseClaims(token).get("role", String.class);
        return switch (role == null ? "" : role) {
            case "ADMIN", "ANALYST", "USER", "VIEWER", "PLATFORM_ADMIN" -> role;
            default -> "USER";
        };
    }

    public String extractTenantId(String token) {
        String tenantId = parseClaims(token).get("tenantId", String.class);
        if (tenantId == null || tenantId.isBlank()
                || !com.aegismesh.backend.tenant.Tenants.isValidSlug(tenantId)) {
            return com.aegismesh.backend.tenant.TenantContext.DEFAULT_TENANT;
        }
        return tenantId;
    }

    public boolean isValid(String token) {
        try {
            Claims claims = parseClaims(token);
            return claims.getExpiration().after(new Date());
        } catch (Exception ex) {
            return false;
        }
    }

    private Claims parseClaims(String token) {
        return Jwts.parser().verifyWith(key).build()
                .parseSignedClaims(token).getPayload();
    }
}
