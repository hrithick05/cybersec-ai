package com.aegismesh.backend.security;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;

class StartupSecretsValidatorTest {

    private static final String STRONG =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private static final String ADMIN_STRONG =
            "M9v!P2q#R7w$L5x@C8n";
    private static final String ANALYST_STRONG =
            "T4y&U6i*K1o(P3a)S9f";

    @Test
    void rejectsWeakSecretsOutsideLocalProfiles() {
        StartupSecretsValidator validator = new StartupSecretsValidator(
                "test-secret-password",
                STRONG,
                STRONG,
                STRONG);

        assertThatThrownBy(() -> validator.run(
                new DefaultApplicationArguments(new String[0])))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_SECRET");
    }

    @Test
    void acceptsStrongIndependentSecrets() {
        StartupSecretsValidator validator = new StartupSecretsValidator(
                STRONG,
                STRONG + "-service",
                ADMIN_STRONG,
                ANALYST_STRONG);

        assertThatCode(() -> validator.run(
                new DefaultApplicationArguments(new String[0])))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsShortServiceToken() {
        StartupSecretsValidator validator = new StartupSecretsValidator(
                STRONG,
                "short",
                STRONG,
                STRONG);

        assertThatThrownBy(() -> validator.run(
                new DefaultApplicationArguments(new String[0])))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("INVESTIGATION_SERVICE_TOKEN");
    }
}
