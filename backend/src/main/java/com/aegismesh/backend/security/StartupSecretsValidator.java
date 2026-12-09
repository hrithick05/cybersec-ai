package com.aegismesh.backend.security;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(
        name = "app.secrets.validate-startup",
        havingValue = "true",
        matchIfMissing = false)
public class StartupSecretsValidator implements ApplicationRunner {

    private static final Set<String> WEAK =
            Set.of("admin", "password", "secret", "test-secret-password",
                    "test-analyst-password", "replace-with");

    private final String jwtSecret;
    private final String serviceToken;
    private final String adminPassword;
    private final String analystPassword;

    public StartupSecretsValidator(
            @Value("${app.jwt.secret:}") String jwtSecret,
            @Value("${app.auth.service-token:}") String serviceToken,
            @Value("${app.auth.password:}") String adminPassword,
            @Value("${app.auth.analyst-password:}") String analystPassword
    ) {
        this.jwtSecret = jwtSecret;
        this.serviceToken = serviceToken;
        this.adminPassword = adminPassword;
        this.analystPassword = analystPassword;
    }

    @Override
    public void run(ApplicationArguments args) {
        requireStrong("JWT_SECRET", jwtSecret, 32);
        requireStrong("INVESTIGATION_SERVICE_TOKEN", serviceToken, 32);
        requireStrong("ADMIN_PASSWORD", adminPassword, 16);
        requireStrong("ANALYST_PASSWORD", analystPassword, 16);
    }

    private void requireStrong(String name, String value, int minimumBytes) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required outside local/test profiles");
        }
        if (value.getBytes(StandardCharsets.UTF_8).length < minimumBytes) {
            throw new IllegalStateException(
                    name + " must contain at least " + minimumBytes + " characters");
        }
        String lower = value.toLowerCase(Locale.ROOT);
        if (WEAK.stream().anyMatch(lower::contains)
                || lower.startsWith("replace-with")) {
            throw new IllegalStateException(name + " is using a weak/default value");
        }
    }
}
