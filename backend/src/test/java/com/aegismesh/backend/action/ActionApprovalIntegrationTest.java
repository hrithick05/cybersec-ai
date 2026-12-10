package com.aegismesh.backend.action;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.aegismesh.backend.action.dto.CreateActionRequest;
import com.aegismesh.backend.security.AppRole;
import com.aegismesh.backend.security.AuthService;
import com.aegismesh.backend.security.JwtService;
import com.aegismesh.backend.security.CreateUserRequest;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import java.time.Instant;
import java.util.UUID;

@SpringBootTest
@AutoConfigureMockMvc
class ActionApprovalIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ActionRepository actionRepository;

    @Autowired
    private BlockedIpRepository blockedIpRepository;

    @Autowired
    private BlockedIpService blockedIpService;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private AuthService authService;

    @Autowired
    private ObjectMapper objectMapper;

    private String analystToken;
    private String adminToken;

    @BeforeEach
    void setUp() throws Exception {
        blockedIpRepository.deleteAll();
        auditLogRepository.deleteAll();
        actionRepository.deleteAll();
        analystToken = login("analyst", "test-analyst-password");
        adminToken = login("admin", "test-secret-password");
    }

    @Test
    void analystCanApproveOnceAndDuplicateClickDoesNotDuplicateAudit() throws Exception {
        long actionId = proposeAction(analystToken);
        mockMvc.perform(get("/api/approvals?status=PENDING")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content.length()").value(1))
                .andExpect(jsonPath("$.content[0].status").value("PENDING"));

        String decision = """
                {"decision":"APPROVED","comment":"Reviewed indicators; approve simulated block."}
                """;
        mockMvc.perform(post("/api/approvals/" + actionId + "/decision")
                        .header("Authorization", "Bearer " + analystToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(decision))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"))
                .andExpect(jsonPath("$.decidedBy").value("analyst"));

        mockMvc.perform(post("/api/approvals/" + actionId + "/decision")
                        .header("Authorization", "Bearer " + analystToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(decision))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/approvals/" + actionId + "/decision")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"decision\":\"REJECTED\",\"comment\":\"conflict\"}"))
                .andExpect(status().isConflict());
        mockMvc.perform(get("/api/audit-logs")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].actor").value("analyst"));
    }

    @Test
    void ordinaryUserAndServiceTokenCannotAccessApprovalQueue() throws Exception {
        String username = "reader-" + UUID.randomUUID().toString().substring(0, 8);
        authService.createUser(new CreateUserRequest(
                username, "Strong-Temporary-Password-3", AppRole.USER));
        String userToken = jwtService.generateToken(username, "USER");
        mockMvc.perform(get("/api/approvals")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/approvals")
                        .header("X-Service-Token", "test-investigation-token-0123456789"))
                .andExpect(status().isForbidden());
    }

    @Test
    void approvedActionCanOnlyCreateAnIdempotentSimulatedBlock() throws Exception {
        long actionId = proposeAction(adminToken);
        mockMvc.perform(post("/api/approvals/" + actionId + "/decision")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"decision\":\"APPROVED\",\"comment\":\"Approved for simulation.\"}"))
                .andExpect(status().isOk());

        String simulate = "{\"actionId\":" + actionId + "}";
        for (int attempt = 0; attempt < 2; attempt++) {
            mockMvc.perform(post("/api/blocked-ips/simulated")
                            .header("X-Service-Token", "test-investigation-token-0123456789")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(simulate))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.mode").value("SIMULATED"))
                    .andExpect(jsonPath("$.target").value("8.8.8.8"));
        }
        org.assertj.core.api.Assertions.assertThat(blockedIpRepository.count()).isEqualTo(1);
        mockMvc.perform(get("/api/blocked-ips")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1));
    }

    @Test
    void approvedActionCanRecordDryRunWithoutCreatingBlock() throws Exception {
        long actionId = proposeAction(adminToken);
        mockMvc.perform(post("/api/approvals/" + actionId + "/decision")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"decision\":\"APPROVED\",\"comment\":\"Approved for dry-run.\"}"))
                .andExpect(status().isOk());

        String dryRun = """
                {"actionId":%d,"beforeState":"{\\"blocked\\":false}",
                "afterState":"{\\"blocked\\":null}",
                "rollbackPayload":"{\\"iptables\\":\\"iptables -D INPUT -s 8.8.8.8/32 -j DROP\\"}",
                "rollbackPath":"iptables -D INPUT -s 8.8.8.8/32 -j DROP"}
                """.formatted(actionId);
        mockMvc.perform(post("/api/blocked-ips/dry-run")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(dryRun))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.adapterMode").value("DRY_RUN"));

        assertThat(blockedIpRepository.count()).isEqualTo(0);
        mockMvc.perform(get("/api/audit-logs")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].adapterMode").value("DRY_RUN"))
                .andExpect(jsonPath("$[0].rollbackPayload").exists());

        mockMvc.perform(post("/api/blocked-ips/" + actionId + "/rollback")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ROLLED_BACK"))
                .andExpect(jsonPath("$.real").value(false));
        assertThat(blockedIpRepository.count()).isEqualTo(0);
    }

    @Test
    void expiredBlockPurgePreservesAuditHistory() throws Exception {
        long actionId = proposeAction(adminToken);
        mockMvc.perform(post("/api/approvals/" + actionId + "/decision")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"decision\":\"APPROVED\",\"comment\":\"Approved for expiry test.\"}"))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/blocked-ips/simulated")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"actionId\":" + actionId + "}"))
                .andExpect(status().isCreated());

        BlockedIp block = blockedIpRepository.findByAction_Id(actionId).orElseThrow();
        block.setExpiresAt(Instant.now().minusSeconds(1));
        blockedIpRepository.saveAndFlush(block);
        long auditCountBeforePurge = auditLogRepository.count();
        assertThat(auditCountBeforePurge).isEqualTo(1);

        blockedIpService.purgeExpiredBlocks();

        assertThat(blockedIpRepository.findByAction_Id(actionId)).isEmpty();
        assertThat(auditLogRepository.count()).isEqualTo(auditCountBeforePurge);
        mockMvc.perform(get("/api/audit-logs")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].comment")
                        .value("Approved for expiry test."));
    }

    private long proposeAction(String token) throws Exception {
        String response = mockMvc.perform(post("/api/actions")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CreateActionRequest(null, "BLOCK_IP", "8.8.8.8",
                                        "HIGH", "Single public IP", "Repeated malicious traffic",
                                        null))))
                .andExpect(status().isCreated())
                .andReturn()
                .getResponse()
                .getContentAsString();
        JsonNode node = objectMapper.readTree(response);
        return node.get("id").asLong();
    }

    private String login(String username, String password) throws Exception {
        String response = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new com.aegismesh.backend.security.AuthController.LoginRequest(
                                        username, password))))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        return objectMapper.readTree(response).get("token").asText();
    }
}
