package com.aegismesh.backend.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class UserBootstrap implements ApplicationRunner {

    private final AuthService authService;
    private final String adminUsername;
    private final String adminPassword;
    private final String analystUsername;
    private final String analystPassword;

    public UserBootstrap(
            AuthService authService,
            @Value("${app.auth.username:admin}") String adminUsername,
            @Value("${app.auth.password:}") String adminPassword,
            @Value("${app.auth.analyst-username:}") String analystUsername,
            @Value("${app.auth.analyst-password:}") String analystPassword
    ) {
        this.authService = authService;
        this.adminUsername = adminUsername;
        this.adminPassword = adminPassword;
        this.analystUsername = analystUsername;
        this.analystPassword = analystPassword;
    }

    @Override
    public void run(ApplicationArguments args) {
        authService.bootstrapUser(adminUsername, adminPassword, AppRole.ADMIN);
        authService.bootstrapUser(analystUsername, analystPassword, AppRole.ANALYST);
    }
}
