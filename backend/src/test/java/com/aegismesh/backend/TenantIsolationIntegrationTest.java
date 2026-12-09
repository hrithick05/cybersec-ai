package com.aegismesh.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.aegismesh.backend.action.Action;
import com.aegismesh.backend.action.ActionRepository;
import com.aegismesh.backend.action.ActionStatus;
import com.aegismesh.backend.action.ActionType;
import com.aegismesh.backend.action.AuditLogRepository;
import com.aegismesh.backend.action.BlockedIpRepository;
import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.AlertRepository;
import com.aegismesh.backend.alert.RedisAlertState;
import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.IncidentRepository;
import com.aegismesh.backend.incident.IncidentStatus;
import com.aegismesh.backend.incident.RedisIncidentState;
import com.aegismesh.backend.report.IncidentReport;
import com.aegismesh.backend.report.IncidentReportRepository;
import com.aegismesh.backend.security.AppRole;
import com.aegismesh.backend.security.AppUserRepository;
import com.aegismesh.backend.security.AuthService;
import com.aegismesh.backend.security.CreateUserRequest;
import com.aegismesh.backend.tenant.Organization;
import com.aegismesh.backend.tenant.OrganizationRepository;
import com.aegismesh.backend.tenant.TenantContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.jdbc.core.JdbcTemplate;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Phase 1 acceptance: tenant isolation. A user of tenant A must receive
 * 404/403 for every tenant-B resource id on every endpoint, viewers are
 * read-only, and platform admins manage organizations.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TenantIsolationIntegrationTest {

    private static final String REPORT_JSON = """
            {
              "executiveSummary":"Incident reached ACTIONED.",
              "timeline":[{"timestamp":"2026-12-06T11:03:00Z","event":"Alert observed"}],
              "affectedAssets":["10.0.0.10"],
              "attackDescription":"Repeated failed logins.",
              "mitreMapping":{"techniqueId":"T1110","tactic":"Credential Access","rationale":"Auth failures."},
              "actionsTaken":["BLOCK_IP simulated."],
              "recommendations":[{"priority":"HIGH","recommendation":"Review.","rationale":"Evidence."}],
              "lessonsLearned":["Keep evidence."],
              "dataGaps":[]
            }
            """;

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private OrganizationRepository organizations;
    @Autowired private AppUserRepository users;
    @Autowired private IncidentRepository incidents;
    @Autowired private AlertRepository alerts;
    @Autowired private ActionRepository actions;
    @Autowired private IncidentReportRepository reports;
    @Autowired private AuditLogRepository auditLogs;
    @Autowired private BlockedIpRepository blockedIps;
    @Autowired private AuthService authService;
    @Autowired private JdbcTemplate jdbc;

    @MockBean private RedisAlertState redisAlertState;
    @MockBean private RedisIncidentState redisIncidentState;
    @MockBean private KafkaTemplate<String, String> kafkaTemplate;

    private String adminToken;       // default tenant ADMIN (bootstrap)
    private String acmeAdminToken;   // tenant "acme" ADMIN
    private String viewerToken;      // default tenant VIEWER
    private String platformToken;    // default tenant PLATFORM_ADMIN

    private Incident acmeIncident;
    private Alert acmeAlert;
    private Action acmeAction;
    private IncidentReport acmeReport;
    private Incident defaultIncident;
    private Action defaultAction;

    @BeforeEach
    void setUp() throws Exception {
        // Native deletes bypass the Hibernate tenant filter so every tenant's
        // rows are removed between tests.
        for (String table : new String[]{
                "reports", "resource_access_logs", "audit_logs", "blocked_ips",
                "proposed_actions", "incident_alerts", "alerts", "incidents"}) {
            jdbc.execute("DELETE FROM " + table);
        }
        jdbc.execute("DELETE FROM app_users WHERE username NOT IN ('admin', 'analyst')");
        jdbc.execute("DELETE FROM organizations WHERE slug <> 'default'");

        organizations.save(new Organization("acme", "Acme Corp"));

        authService.createUser(new CreateUserRequest(
                "acme-admin", "acme-admin-secret-1", AppRole.ADMIN), "acme", false);
        authService.createUser(new CreateUserRequest(
                "default-viewer", "viewer-secret-1234", AppRole.VIEWER), "default", false);
        authService.createUser(new CreateUserRequest(
                "platform-admin", "platform-secret-1", AppRole.PLATFORM_ADMIN),
                "default", true);

        adminToken = login("admin", "test-secret-password");
        acmeAdminToken = login("acme-admin", "acme-admin-secret-1");
        viewerToken = login("default-viewer", "viewer-secret-1234");
        platformToken = login("platform-admin", "platform-secret-1");
        assertThat(acmeAdminToken).isNotBlank();
        assertThat(viewerToken).isNotBlank();
        assertThat(platformToken).isNotBlank();

        // Tenant "acme" resources.
        TenantContext.set("acme");
        try {
            acmeIncident = incidents.saveAndFlush(new Incident(
                    "Acme incident", "acme summary", Severity.HIGH, 0.9));
            acmeIncident.setSrcIp("45.155.204.10");
            incidents.saveAndFlush(acmeIncident);
            acmeAlert = alerts.saveAndFlush(new Alert(
                    "acme-alert-1", "evt-acme-1", Instant.parse("2026-12-06T10:00:00Z"),
                    "45.155.204.10", "10.0.0.2", "Brute Force", 0.9, "v1", Severity.HIGH));
            acmeAction = actions.saveAndFlush(new Action(ActionType.BLOCK_IP, "45.155.204.10"));
            acmeAction.setIncident(acmeIncident);
            acmeAction.setProposalId("prop-acme-1");
            acmeAction.setStatus(ActionStatus.PENDING);
            actions.saveAndFlush(acmeAction);
            acmeReport = reports.saveAndFlush(
                    new IncidentReport(acmeIncident, REPORT_JSON));
        } finally {
            TenantContext.clear();
        }

        // Default tenant resources (for symmetry + viewer tests).
        TenantContext.set("default");
        try {
            defaultIncident = incidents.saveAndFlush(new Incident(
                    "Default incident", "default summary", Severity.MEDIUM, 0.8));
            defaultIncident.setSrcIp("203.0.113.9");
            incidents.saveAndFlush(defaultIncident);
            defaultAction = actions.saveAndFlush(new Action(ActionType.BLOCK_IP, "203.0.113.9"));
            defaultAction.setIncident(defaultIncident);
            defaultAction.setProposalId("prop-default-1");
            defaultAction.setStatus(ActionStatus.PENDING);
            actions.saveAndFlush(defaultAction);
        } finally {
            TenantContext.clear();
        }
    }

    private String login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                java.util.Map.of("username", username, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        return body.get("token").asText();
    }

    private String bearer(String token) {
        return "Bearer " + token;
    }

    @Test
    void responseConfigIsTenantScopedBetweenAcmeAndDefault() {
        Organization acme = organizations.findBySlug("acme").orElseThrow();
        acme.setResponseAdapterMode("DRY_RUN");
        acme.setEnabledResponseActions("BLOCK_IP");
        acme.setRealResponseEnabled(false);
        acme.setRealResponseAllowedCidrs("10.0.0.0/8");
        acme.setResponseBlockTtlSeconds(60);
        organizations.save(acme);

        Organization defaultOrg = organizations.findBySlug("default").orElseThrow();
        defaultOrg.setResponseAdapterMode("SIMULATED");
        defaultOrg.setEnabledResponseActions("BLOCK_IP");
        defaultOrg.setRealResponseEnabled(false);
        defaultOrg.setRealResponseAllowedCidrs("203.0.113.0/24");
        defaultOrg.setResponseBlockTtlSeconds(3600);
        organizations.save(defaultOrg);

        Organization reloadedAcme = organizations.findBySlug("acme").orElseThrow();
        Organization reloadedDefault = organizations.findBySlug("default").orElseThrow();
        assertThat(reloadedAcme.getResponseAdapterMode()).isEqualTo("DRY_RUN");
        assertThat(reloadedAcme.getResponseBlockTtlSeconds()).isEqualTo(60);
        assertThat(reloadedAcme.getRealResponseAllowedCidrs()).isEqualTo("10.0.0.0/8");
        assertThat(reloadedDefault.getResponseAdapterMode()).isEqualTo("SIMULATED");
        assertThat(reloadedDefault.getResponseBlockTtlSeconds()).isEqualTo(3600);
        assertThat(reloadedDefault.getRealResponseAllowedCidrs()).isEqualTo("203.0.113.0/24");
    }

    @Test
    void defaultTenantAdminGets404OnEveryAcmeResourceId() throws Exception {
        // Incidents
        mockMvc.perform(get("/api/incidents/" + acmeIncident.getId())
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/incidents/" + acmeIncident.getId() + "/alerts")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isNotFound());
        mockMvc.perform(patch("/api/incidents/" + acmeIncident.getId() + "/status")
                        .header("Authorization", bearer(adminToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"INVESTIGATING\"}"))
                .andExpect(status().isNotFound());
        mockMvc.perform(post("/api/incidents/" + acmeIncident.getId() + "/analysis/retry")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isNotFound());
        mockMvc.perform(put("/api/incidents/" + acmeIncident.getId() + "/analysis")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"analysis\":\"x\",\"evidence\":[\"e\"],"
                                + "\"severity\":\"HIGH\",\"analysisConfidence\":0.5,"
                                + "\"severityJustification\":\"j\"}"))
                .andExpect(status().isNotFound());

        // Alerts
        mockMvc.perform(get("/api/alerts/" + acmeAlert.getId())
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isNotFound());
        mockMvc.perform(patch("/api/alerts/" + acmeAlert.getId() + "/status")
                        .header("Authorization", bearer(adminToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACKNOWLEDGED\"}"))
                .andExpect(status().isNotFound());

        // Actions / approvals
        mockMvc.perform(get("/api/actions/" + acmeAction.getId())
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isNotFound());
        mockMvc.perform(patch("/api/actions/" + acmeAction.getId() + "/decision")
                        .header("Authorization", bearer(adminToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"decision\":\"APPROVED\",\"comment\":\"x\"}"))
                .andExpect(status().isNotFound());
        mockMvc.perform(post("/api/approvals/" + acmeAction.getId() + "/decision")
                        .header("Authorization", bearer(adminToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"decision\":\"APPROVED\",\"comment\":\"x\"}"))
                .andExpect(status().isNotFound());

        // Reports
        mockMvc.perform(get("/api/reports/" + acmeReport.getId())
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/reports/" + acmeReport.getId() + "/pdf")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isNotFound());
    }

    @Test
    void listEndpointsNeverLeakOtherTenantRows() throws Exception {
        mockMvc.perform(get("/api/incidents")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));
        mockMvc.perform(get("/api/alerts")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0));
        mockMvc.perform(get("/api/actions")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));
        mockMvc.perform(get("/api/reports")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].id").isEmpty());
        mockMvc.perform(get("/api/audit-logs")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].actionId").isEmpty());
        mockMvc.perform(get("/api/blocked-ips")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].id").isEmpty());
    }

    @Test
    void sameSourceIpNeverGroupsAcrossTenants() {
        String sharedIp = "198.51.100.77";

        TenantContext.set("acme");
        Incident acmeSide;
        try {
            Incident inc = new Incident("acme ip", "s", Severity.HIGH, 0.9);
            inc.setSrcIp(sharedIp);
            acmeSide = incidents.saveAndFlush(inc);
        } finally {
            TenantContext.clear();
        }

        TenantContext.set("default");
        Incident defaultSide;
        try {
            Incident inc = new Incident("default ip", "s", Severity.HIGH, 0.9);
            inc.setSrcIp(sharedIp);
            defaultSide = incidents.saveAndFlush(inc);
        } finally {
            TenantContext.clear();
        }

        assertThat(acmeSide.getId()).isNotEqualTo(defaultSide.getId());
        assertThat(acmeSide.getTenantId()).isEqualTo("acme");
        assertThat(defaultSide.getTenantId()).isEqualTo("default");

        // Each tenant's open-incident lookup sees only its own row.
        TenantContext.set("acme");
        try {
            var found = incidents.findFirstBySrcIpAndStatusOrderByLastSeenDesc(
                    sharedIp, IncidentStatus.OPEN);
            assertThat(found).isPresent();
            assertThat(found.get().getId()).isEqualTo(acmeSide.getId());
        } finally {
            TenantContext.clear();
        }
        TenantContext.set("default");
        try {
            var found = incidents.findFirstBySrcIpAndStatusOrderByLastSeenDesc(
                    sharedIp, IncidentStatus.OPEN);
            assertThat(found).isPresent();
            assertThat(found.get().getId()).isEqualTo(defaultSide.getId());
        } finally {
            TenantContext.clear();
        }
    }

    @Test
    void acmeAdminSeesOnlyAcmeResources() throws Exception {
        mockMvc.perform(get("/api/incidents/" + acmeIncident.getId())
                        .header("Authorization", bearer(acmeAdminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(acmeIncident.getId()));
        mockMvc.perform(get("/api/incidents/" + defaultIncident.getId())
                        .header("Authorization", bearer(acmeAdminToken)))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/reports/" + acmeReport.getId())
                        .header("Authorization", bearer(acmeAdminToken)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/incidents")
                        .header("Authorization", bearer(acmeAdminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));
    }

    @Test
    void viewerCannotApproveRetryOrChangeStatus() throws Exception {
        // Reads still work for VIEWER.
        mockMvc.perform(get("/api/incidents/" + defaultIncident.getId())
                        .header("Authorization", bearer(viewerToken)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/actions")
                        .header("Authorization", bearer(viewerToken)))
                .andExpect(status().isOk());

        // Mutations are forbidden.
        mockMvc.perform(post("/api/approvals/" + defaultAction.getId() + "/decision")
                        .header("Authorization", bearer(viewerToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"decision\":\"APPROVED\",\"comment\":\"viewer attempt\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(patch("/api/actions/" + defaultAction.getId() + "/decision")
                        .header("Authorization", bearer(viewerToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"decision\":\"APPROVED\",\"comment\":\"viewer attempt\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/incidents/" + defaultIncident.getId() + "/analysis/retry")
                        .header("Authorization", bearer(viewerToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(patch("/api/incidents/" + defaultIncident.getId() + "/status")
                        .header("Authorization", bearer(viewerToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"INVESTIGATING\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(patch("/api/alerts/1/status")
                        .header("Authorization", bearer(viewerToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACKNOWLEDGED\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void tenantAdminCannotGrantPlatformAdmin() throws Exception {
        mockMvc.perform(post("/api/admin/users")
                        .header("Authorization", bearer(adminToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "username", "sneaky-admin",
                                "password", "sneaky-password-1",
                                "role", "PLATFORM_ADMIN"))))
                .andExpect(status().isBadRequest());
    }

    @Test
    void platformAdminManagesOrganizations() throws Exception {
        mockMvc.perform(post("/api/platform/organizations")
                        .header("Authorization", bearer(platformToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slug\":\"beta\",\"name\":\"Beta Corp\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.slug").value("beta"));

        // Tenant ADMIN cannot reach platform endpoints.
        mockMvc.perform(get("/api/platform/organizations")
                        .header("Authorization", bearer(adminToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/platform/organizations")
                        .header("Authorization", bearer(adminToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slug\":\"gamma\",\"name\":\"Gamma\"}"))
                .andExpect(status().isForbidden());

        // Duplicate slug is rejected.
        mockMvc.perform(post("/api/platform/organizations")
                        .header("Authorization", bearer(platformToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slug\":\"beta\",\"name\":\"Beta Again\"}"))
                .andExpect(status().isConflict());
    }
}
