package com.aegismesh.backend.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
class AdminUserIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private AuthService authService;

    @Autowired
    private AppUserRepository users;

    private String adminToken() {
        return jwtService.generateToken("admin", "ADMIN");
    }

    @Test
    void adminCanCreateChangeRoleAndDisableUsersButAnalystsCannotManageUsers()
            throws Exception {
        String username = "user-" + UUID.randomUUID().toString().substring(0, 8);
        String password = "Strong-Temporary-Password-1";
        String admin = adminToken();

        mockMvc.perform(get("/api/admin/users")
                        .header("Authorization", "Bearer " + jwtService.generateToken(
                                "analyst", "ANALYST")))
                .andExpect(status().isForbidden());

        String created = mockMvc.perform(post("/api/admin/users")
                        .header("Authorization", "Bearer " + admin)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CreateUserRequest(username, password, AppRole.USER))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.enabled").value(true))
                .andReturn().getResponse().getContentAsString();
        JsonNode user = objectMapper.readTree(created);
        long id = user.get("id").asLong();

        MvcResult userLogin = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username
                                + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("USER"))
                .andReturn();
        String oldUserToken = objectMapper.readTree(
                userLogin.getResponse().getContentAsString()).get("token").asText();

        mockMvc.perform(patch("/api/admin/users/" + id)
                        .header("Authorization", "Bearer " + admin)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"ANALYST\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ANALYST"))
                .andReturn();

        mockMvc.perform(get("/api/admin/users")
                        .header("Authorization", "Bearer " + oldUserToken))
                .andExpect(status().isUnauthorized());

        MvcResult analystLogin = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username
                                + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ANALYST"))
                .andReturn();
        String analystToken = objectMapper.readTree(
                analystLogin.getResponse().getContentAsString()).get("token").asText();

        mockMvc.perform(patch("/api/admin/users/" + id)
                        .header("Authorization", "Bearer " + admin)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));

        mockMvc.perform(get("/api/admin/users")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username
                                + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void failedLoginsLockAccountAndLastAdminCannotBeDisabled() throws Exception {
        String username = "lock-" + UUID.randomUUID().toString().substring(0, 8);
        String password = "Strong-Temporary-Password-2";
        authService.createUser(new CreateUserRequest(username, password, AppRole.USER));

        for (int attempt = 0; attempt < 5; attempt++) {
            mockMvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"" + username
                                    + "\",\"password\":\"wrong-password\"}"))
                    .andExpect(status().isUnauthorized());
        }
        assertThat(users.findByUsername(username).orElseThrow().getLockedUntil()).isNotNull();
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username
                                + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isUnauthorized());

        long adminId = users.findByUsername("admin").orElseThrow().getId();
        mockMvc.perform(patch("/api/admin/users/" + adminId)
                        .header("Authorization", "Bearer " + adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":false}"))
                .andExpect(status().isConflict());
    }

    @Test
    void authResponsesIncludeSecureHeadersAndShortTokenExpiry() throws Exception {
        mockMvc.perform(get("/api/admin/users")
                        .header("Authorization", "Bearer " + adminToken()))
                .andExpect(status().isOk())
                .andExpect(header().exists("Content-Security-Policy"))
                .andExpect(header().exists("X-Content-Type-Options"))
                .andExpect(header().exists("X-Correlation-ID"));

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"test-secret-password\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.expiresInMs").value(900000));
    }

    @Test
    void perAddressLoginLimiterUsesAWindowedAttemptLimit() {
        LoginRateLimiter limiter = new LoginRateLimiter(2, 60_000);
        assertThat(limiter.tryAcquire("192.0.2.10")).isTrue();
        assertThat(limiter.tryAcquire("192.0.2.10")).isTrue();
        assertThat(limiter.tryAcquire("192.0.2.10")).isFalse();
        assertThat(limiter.tryAcquire("192.0.2.11")).isTrue();
    }
}
