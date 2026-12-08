package com.aegismesh.backend.ingest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.aegismesh.backend.security.AppRole;
import com.aegismesh.backend.security.AuthService;
import com.aegismesh.backend.security.CreateUserRequest;
import com.aegismesh.backend.tenant.Organization;
import com.aegismesh.backend.tenant.OrganizationRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Phase 3 acceptance: tenant API keys authenticate ingestion, the tenant is
 * derived from the key (never the payload), keys are hashed at rest and
 * revocable, and ingestion is rate-limited.
 */
@SpringBootTest
@AutoConfigureMockMvc
class IngestApiIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private OrganizationRepository organizations;
    @Autowired private AuthService authService;
    @Autowired private JdbcTemplate jdbc;

    @MockBean private KafkaTemplate<String, String> kafkaTemplate;

    private String adminToken;
    private String acmeAdminToken;
    private String viewerToken;
    private String defaultKey;
    private String acmeKey;

    @BeforeEach
    void setUp() throws Exception {
        jdbc.execute("DELETE FROM tenant_api_keys");
        jdbc.execute("DELETE FROM organizations WHERE slug <> 'default'");
        jdbc.execute("DELETE FROM app_users WHERE username NOT IN ('admin', 'analyst')");
        organizations.save(new Organization("acme", "Acme Corp"));
        authService.createUser(new CreateUserRequest(
                "acme-admin-3", "acme-admin-secret-1", AppRole.ADMIN), "acme", false);
        authService.createUser(new CreateUserRequest(
                "viewer-3", "viewer-secret-1234", AppRole.VIEWER), "default", false);
        adminToken = login("admin", "test-secret-password");
        acmeAdminToken = login("acme-admin-3", "acme-admin-secret-1");
        viewerToken = login("viewer-3", "viewer-secret-1234");
        defaultKey = createKey(adminToken, "default-key", null);
        acmeKey = createKey(acmeAdminToken, "acme-key", null);
    }

    private String login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                java.util.Map.of("username", username,
                                        "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .get("token").asText();
    }

    private String createKey(String token, String name, Integer rpm)
            throws Exception {
        String body = rpm == null
                ? "{\"name\":\"" + name + "\"}"
                : "{\"name\":\"" + name + "\",\"rateLimitRpm\":" + rpm + "}";
        MvcResult result = mockMvc.perform(post("/api/ingest/keys")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .get("key").asText();
    }

    @Test
    void keyCreationReturnsPlaintextOnceAndStoresOnlyHash() throws Exception {
        assertThat(defaultKey).startsWith("amk_default_");
        MvcResult list = mockMvc.perform(get("/api/ingest/keys")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode keys = objectMapper.readTree(list.getResponse().getContentAsString());
        assertThat(keys).hasSize(1);
        assertThat(keys.get(0).get("keyPrefix").asText()).isEqualTo(defaultKey.substring(0, 16));
        assertThat(keys.get(0).has("key")).isFalse();
        // DB stores the hash, never the plaintext.
        String hash = jdbc.queryForObject(
                "SELECT key_hash FROM tenant_api_keys WHERE tenant_id='default'",
                String.class);
        assertThat(hash).hasSize(64);
        assertThat(hash).doesNotContain(defaultKey);
    }

    @Test
    void ingestPublishesEnvelopeWithKeyDerivedTenant() throws Exception {
        mockMvc.perform(post("/api/ingest/events/auth_log")
                        .header("X-Api-Key", defaultKey)
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("Dec  6 11:00:01 web-01 sshd[1]: Failed password for root from 45.155.204.10 port 51000 ssh2\n"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.accepted").value(1))
                .andExpect(jsonPath("$.topic").value("events.auth_log"));

        ArgumentCaptor<String> payload = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate, atLeastOnce()).send(
                eq("events.auth_log"), eq("default"), payload.capture());
        JsonNode envelope = objectMapper.readTree(payload.getValue());
        assertThat(envelope.get("schema").asText()).isEqualTo("ingest.v1");
        assertThat(envelope.get("event_class").asText()).isEqualTo("auth_log");
        assertThat(envelope.get("tenant_id").asText()).isEqualTo("default");
        assertThat(envelope.get("raw").asText()).contains("Failed password");
    }

    @Test
    void acmeKeyCanOnlyIngestAsAcme() throws Exception {
        // Even if the raw payload claims another tenant, the envelope tenant
        // comes from the key.
        String sneaky = "{\"tenant_id\":\"default\",\"message\":\"x\"}";
        mockMvc.perform(post("/api/ingest/events/server_log")
                        .header("X-Api-Key", acmeKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(sneaky))
                .andExpect(status().isAccepted());

        ArgumentCaptor<String> payload = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate).send(
                eq("events.server_log"), eq("acme"), payload.capture());
        JsonNode envelope = objectMapper.readTree(payload.getValue());
        assertThat(envelope.get("tenant_id").asText()).isEqualTo("acme");
    }

    @Test
    void unknownAndRevokedKeysAreRejected() throws Exception {
        mockMvc.perform(post("/api/ingest/events/auth_log")
                        .header("X-Api-Key", "amk_default_deadbeef")
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("line"))
                .andExpect(status().isUnauthorized());

        long keyId = jdbc.queryForObject(
                "SELECT id FROM tenant_api_keys WHERE tenant_id='default' LIMIT 1",
                Long.class);
        mockMvc.perform(delete("/api/ingest/keys/" + keyId)
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/ingest/events/auth_log")
                        .header("X-Api-Key", defaultKey)
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("line"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void viewerCannotManageKeys() throws Exception {
        mockMvc.perform(post("/api/ingest/keys")
                        .header("Authorization", "Bearer " + viewerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"x\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/ingest/keys/1")
                        .header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isForbidden());
        // But viewers can still list their tenant's keys.
        mockMvc.perform(get("/api/ingest/keys")
                        .header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isOk());
    }

    @Test
    void acmeAdminCannotSeeOrRevokeDefaultKeys() throws Exception {
        mockMvc.perform(get("/api/ingest/keys")
                        .header("Authorization", "Bearer " + acmeAdminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].tenantId").value("acme"));
        long defaultKeyId = jdbc.queryForObject(
                "SELECT id FROM tenant_api_keys WHERE tenant_id='default' LIMIT 1",
                Long.class);
        mockMvc.perform(delete("/api/ingest/keys/" + defaultKeyId)
                        .header("Authorization", "Bearer " + acmeAdminToken))
                .andExpect(status().isNotFound());
    }

    @Test
    void perKeyRateLimitReturns429() throws Exception {
        String limited = createKey(adminToken, "limited", 2);
        for (int i = 0; i < 2; i++) {
            mockMvc.perform(post("/api/ingest/events/server_log")
                            .header("X-Api-Key", limited)
                            .contentType(MediaType.TEXT_PLAIN)
                            .content("log line " + i))
                    .andExpect(status().isAccepted());
        }
        mockMvc.perform(post("/api/ingest/events/server_log")
                        .header("X-Api-Key", limited)
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("log line 3"))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void validationRejectsBadRequests() throws Exception {
        mockMvc.perform(post("/api/ingest/events/not_a_class")
                        .header("X-Api-Key", defaultKey)
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("x"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(post("/api/ingest/events/auth_log")
                        .header("X-Api-Key", defaultKey)
                        .contentType(MediaType.TEXT_PLAIN)
                        .content(""))
                .andExpect(status().isBadRequest());
    }

    @Test
    void jsonArrayBodyPublishesEachRecord() throws Exception {
        mockMvc.perform(post("/api/ingest/events/firewall_alert")
                        .header("X-Api-Key", defaultKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("[{\"src\":\"1.1.1.1\"},{\"src\":\"2.2.2.2\"}]"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.accepted").value(2));
        verify(kafkaTemplate, org.mockito.Mockito.times(2)).send(
                anyString(), anyString(), anyString());
    }
}
