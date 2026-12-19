package com.aegismesh.backend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.clearInvocations;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.AlertRepository;
import com.aegismesh.backend.alert.RedisAlertState;
import com.aegismesh.backend.alert.AlertService;
import com.aegismesh.backend.alert.AlertStatus;
import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.alert.kafka.DetectionAlertMessage;
import com.aegismesh.backend.incident.IncidentRepository;
import com.aegismesh.backend.incident.IncidentService;
import com.aegismesh.backend.incident.IncidentStatus;
import com.aegismesh.backend.incident.InvestigationDispatcher;
import com.aegismesh.backend.incident.BulkRetryRateLimiter;
import com.aegismesh.backend.incident.RedisIncidentState;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
class AlertApiIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AlertRepository repository;

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private AlertService alertService;

    @Autowired
    private IncidentService incidentService;

    @Autowired
    private ObjectMapper objectMapper;

    @MockBean
    private RedisAlertState redisAlertState;

    @MockBean
    private RedisIncidentState redisIncidentState;

    @MockBean
    private BulkRetryRateLimiter bulkRetryRateLimiter;

    @MockBean
    private InvestigationDispatcher investigationDispatcher;

    @MockBean
    private KafkaTemplate<String, String> kafkaTemplate;

    private String token;

    @BeforeEach
    void setUp() throws Exception {
        incidentRepository.deleteAll();
        repository.deleteAll();
        ConcurrentMap<String, String> deduplicated = new ConcurrentHashMap<>();
        when(redisAlertState.findDeduplicatedAlertId(anyString(), anyString()))
                .thenAnswer(invocation -> deduplicated.get(
                        invocation.getArgument(0) + "\u0000" + invocation.getArgument(1)));
        when(redisAlertState.claimDeduplication(anyString(), anyString(), anyString()))
                .thenAnswer(invocation -> deduplicated.putIfAbsent(
                        invocation.getArgument(0) + "\u0000" + invocation.getArgument(1),
                        invocation.getArgument(2)) == null);
        when(kafkaTemplate.send(eq("incidents.created"), anyString(), anyString()))
                .thenReturn(CompletableFuture.<SendResult<String, String>>completedFuture(null));
        MvcResult login = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"test-only-password-placeholder\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode body = objectMapper.readTree(login.getResponse().getContentAsString());
        token = body.get("token").asText();
        assertThat(token).isNotBlank();
    }

    private void seedAlert(String alertId) {
        alertService.ingest(new DetectionAlertMessage(
                alertId, "evt-" + alertId, Instant.parse("2026-12-04T14:43:43Z"),
                "10.0.0.1", "10.0.0.2", "DoS/DDoS-" + alertId, 0.92, "v1"));
    }

    @Test
    void unauthenticatedRequestsAreRejected() throws Exception {
        mockMvc.perform(get("/api/alerts"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/alerts/summary"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginRejectsBadCredentials() throws Exception {
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"wrong\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void authenticatedListGetSummaryAndRecent() throws Exception {
        seedAlert("int-1");
        seedAlert("int-2");

        mockMvc.perform(get("/api/alerts")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.content[0].alertId").exists());

        mockMvc.perform(get("/api/alerts/summary")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(2))
                .andExpect(jsonPath("$.byStatus.NEW").value(2));

        mockMvc.perform(get("/api/alerts/recent?limit=5")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));
    }

    @Test
    void getByIdAndFiltering() throws Exception {
        seedAlert("f-1");
        Alert saved = repository.findByAlertId("f-1").orElseThrow();

        mockMvc.perform(get("/api/alerts/" + saved.getId())
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertId").value("f-1"))
                .andExpect(jsonPath("$.severity").value("CRITICAL"))
                .andExpect(jsonPath("$.status").value("NEW"));

        mockMvc.perform(get("/api/alerts?severity=CRITICAL&attackType=DoS")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));

        mockMvc.perform(get("/api/alerts?severity=LOW")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0));

        mockMvc.perform(get("/api/alerts/99999")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("Not Found"));
    }

    @Test
    void originFilterSeparatesSyntheticAndModelAlerts() throws Exception {
        seedAlert("model-origin");
        alertService.ingest(new DetectionAlertMessage(
                "synthetic-demo", "evt-synthetic-demo",
                Instant.parse("2026-12-04T14:43:43Z"),
                "10.0.0.3", "10.0.0.4", "SyntheticDemo", 0.99,
                "demo-simulated"));
        alertService.ingest(new DetectionAlertMessage(
                "synthetic-validation", "evt-synthetic-validation",
                Instant.parse("2026-12-04T14:43:43Z"),
                "10.0.0.5", "10.0.0.6", "SyntheticValidation", 0.99,
                "docker-validation-synthetic"));

        mockMvc.perform(get("/api/alerts?origin=synthetic")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2));

        mockMvc.perform(get("/api/alerts?origin=model")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].modelVersion").value("v1"));

        mockMvc.perform(get("/api/alerts?origin=unknown")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest());
    }

    @Test
    void patchStatusUpdatesAlert() throws Exception {
        seedAlert("p-1");
        Alert saved = repository.findByAlertId("p-1").orElseThrow();

        mockMvc.perform(patch("/api/alerts/" + saved.getId() + "/status")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACKNOWLEDGED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"));

        assertThat(repository.findById(saved.getId()).orElseThrow().getStatus())
                .isEqualTo(AlertStatus.ACKNOWLEDGED);
    }

    @Test
    void patchStatusRejectsUnknownAndMissing() throws Exception {
        seedAlert("p-2");
        Alert saved = repository.findByAlertId("p-2").orElseThrow();

        mockMvc.perform(patch("/api/alerts/" + saved.getId() + "/status")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"BOGUS\"}"))
                .andExpect(status().isBadRequest());

        mockMvc.perform(patch("/api/alerts/99999/status")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"RESOLVED\"}"))
                .andExpect(status().isNotFound());
    }

    @Test
    void paginationAndBadParams() throws Exception {
        for (int i = 0; i < 5; i++) {
            seedAlert("page-" + i);
        }
        mockMvc.perform(get("/api/alerts?page=0&size=2&sort=confidence,asc")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(5))
                .andExpect(jsonPath("$.totalPages").value(3));

        mockMvc.perform(get("/api/alerts?size=999")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest());

        mockMvc.perform(get("/api/alerts?sort=password")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest());
    }

    @Test
    void duplicateKafkaDeliveryIsIdempotent() {
        DetectionAlertMessage message = new DetectionAlertMessage(
                "dup-1", "evt-dup", Instant.parse("2026-12-04T14:43:43Z"),
                "10.0.0.1", "10.0.0.2", "Botnet", 0.8, "v1");

        AlertService.IngestResult first = alertService.ingest(message);
        AlertService.IngestResult second = alertService.ingest(message);

        assertThat(first.created()).isTrue();
        assertThat(second.created()).isFalse();
        assertThat(repository.count()).isEqualTo(1);
    }

    @Test
    void severityMappingEndToEnd() {
        alertService.ingest(new DetectionAlertMessage(
                "sev-low", "e", Instant.now(), "1", "2", "Recon", 0.4, "v"));
        alertService.ingest(new DetectionAlertMessage(
                "sev-high", "e", Instant.now(), "1", "2", "Brute Force", 0.8, "v"));

        assertThat(repository.findByAlertId("sev-low").orElseThrow().getSeverity())
                .isEqualTo(Severity.LOW);
        assertThat(repository.findByAlertId("sev-high").orElseThrow().getSeverity())
                .isEqualTo(Severity.HIGH);
    }

    @Test
    void thousandSameSourceFlowsAreDeduplicatedIntoOneIncident() throws Exception {
        for (int i = 0; i < 1_000; i++) {
            alertService.ingest(new DetectionAlertMessage(
                    "burst-" + i, "event-" + i,
                    Instant.parse("2026-12-06T12:00:00Z").plusMillis(i),
                    "198.51.100.77", "203.0.113.8", "Port Scan",
                    i == 999 ? 0.95 : 0.82, "v1"));
        }

        assertThat(repository.count()).isEqualTo(1);
        assertThat(incidentRepository.count()).isEqualTo(1);
        var incident = incidentRepository.findAll().get(0);
        assertThat(incident.getAlertCount()).isEqualTo(1_000);
        assertThat(incident.getSrcIp()).isEqualTo("198.51.100.77");
        assertThat(incident.getFirstSeen()).isEqualTo(Instant.parse("2026-12-06T12:00:00Z"));
        assertThat(incident.getLastSeen())
                .isEqualTo(Instant.parse("2026-12-06T12:00:00Z").plusMillis(999));
        assertThat(incident.getSeverity()).isEqualTo(Severity.CRITICAL);
        assertThat(repository.findByAlertId("burst-0").orElseThrow().getOccurrenceCount())
                .isEqualTo(1_000);
        verify(kafkaTemplate).send(
                eq("incidents.created"), eq("198.51.100.77"), anyString());

        mockMvc.perform(get("/api/incidents/" + incident.getId() + "/alerts")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].srcIp").value("198.51.100.77"))
                .andExpect(jsonPath("$[0].occurrenceCount").value(1_000));
    }

    @Test
    void serviceTokenCanSaveInvestigationAndTransitionStatusBackToOpen() throws Exception {
        seedAlert("analysis-1");
        var incident = incidentRepository.findAll().get(0);
        incidentService.updateStatus(incident.getId(),
                com.aegismesh.backend.incident.IncidentStatus.INVESTIGATING);

        mockMvc.perform(patch("/api/incidents/" + incident.getId() + "/analysis-pending")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"analysisPending\":true}"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(patch("/api/incidents/" + incident.getId() + "/analysis-pending")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"analysisPending\":true,\"analysisError\":\"HTTP 429: rate limit\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analysisPending").value(true))
                .andExpect(jsonPath("$.analysisError").value("HTTP 429: rate limit"));

        String request = """
                {
                  "analysis": "Repeated failed SSH logins indicate password guessing.",
                  "mitreTechnique": "T1110",
                  "tactic": "Credential Access",
                  "severity": "HIGH",
                  "analysisConfidence": 0.91,
                  "severityJustification": "High-confidence repeated login failures.",
                  "evidence": ["17 recent alerts", "Repeated SSH failures"]
                }
                """;

        mockMvc.perform(put("/api/incidents/" + incident.getId() + "/analysis")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(put("/api/incidents/" + incident.getId() + "/analysis")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("OPEN"))
                .andExpect(jsonPath("$.analysis").value(
                        "Repeated failed SSH logins indicate password guessing."))
                .andExpect(jsonPath("$.mitreTechnique").value("T1110"))
                .andExpect(jsonPath("$.evidence.length()").value(2))
                .andExpect(jsonPath("$.analysisPending").value(false))
                .andExpect(jsonPath("$.analysisError").value(nullValue()));

        var saved = incidentRepository.findById(incident.getId()).orElseThrow();
        assertThat(saved.getStatus())
                .isEqualTo(com.aegismesh.backend.incident.IncidentStatus.OPEN);
        assertThat(saved.getAnalysisEvidence())
                .containsExactly("17 recent alerts", "Repeated SSH failures");
        assertThat(saved.getAnalysisError()).isNull();
    }

    @Test
    void adminCanQueuePendingIncidentRetries() throws Exception {
        seedAlert("retry-pending-1");
        var incident = incidentRepository.findAll().get(0);
        clearInvocations(kafkaTemplate);
        incidentService.updateAnalysisPending(
                incident.getId(), true, "temporary provider failure");

        mockMvc.perform(post("/api/incidents/analysis/retry-pending")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.queued").value(1))
                .andExpect(jsonPath("$.incidents[0]").value(incident.publicId()));

        verify(bulkRetryRateLimiter).reserve(1);
        verify(kafkaTemplate).send(
                eq("incidents.created"), eq("10.0.0.1"), anyString());
    }

    @Test
    void manualRetryIsPausedForRecentProviderRateLimit() throws Exception {
        seedAlert("retry-rate-limit-1");
        var incident = incidentRepository.findAll().get(0);
        incidentService.updateAnalysisPending(
                incident.getId(), true, "HTTP 429: free-models-per-day rate limit");
        when(bulkRetryRateLimiter.providerCooldownRemainingSeconds(
                anyString(), any(Instant.class))).thenReturn(900L);

        mockMvc.perform(post("/api/incidents/" + incident.getId() + "/analysis/retry")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "900"));

        verify(bulkRetryRateLimiter, org.mockito.Mockito.never()).reserveSingle();
    }

    @Test
    void manualRetryRecoversInvestigationStuckWithoutSavedAnalysis() throws Exception {
        seedAlert("retry-stuck-investigation-1");
        var incident = incidentRepository.findAll().get(0);
        incidentService.updateStatus(incident.getId(), IncidentStatus.INVESTIGATING);
        when(bulkRetryRateLimiter.providerCooldownRemainingSeconds(
                anyString(), any(Instant.class))).thenReturn(0L);
        when(investigationDispatcher.retry(incident.getId()))
                .thenReturn(objectMapper.readTree("{\"retried\":true}"));

        mockMvc.perform(post("/api/incidents/" + incident.getId() + "/analysis/retry")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.retried").value(true));

        var retriedIncident = incidentRepository.findById(incident.getId()).orElseThrow();
        assertThat(retriedIncident.getStatus()).isEqualTo(IncidentStatus.OPEN);
        assertThat(retriedIncident.isAnalysisPending()).isTrue();
        assertThat(retriedIncident.getAnalysisError())
                .isEqualTo("Previous investigation did not save analysis; retry requested");
        verify(investigationDispatcher).retry(incident.getId());
    }

    @Test
    void manualRetryRespectsSharedDailyRetryBudget() throws Exception {
        seedAlert("retry-budget-1");
        var incident = incidentRepository.findAll().get(0);
        incidentService.updateAnalysisPending(
                incident.getId(), true, "Provider timeout");
        when(bulkRetryRateLimiter.providerCooldownRemainingSeconds(
                anyString(), any(Instant.class))).thenReturn(0L);
        doThrow(new BulkRetryRateLimiter.BulkRetryRateLimitException(
                "Investigation retry budget exhausted", 3600))
                .when(bulkRetryRateLimiter).reserveSingle();

        mockMvc.perform(post("/api/incidents/" + incident.getId() + "/analysis/retry")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "3600"))
                .andExpect(jsonPath("$.message").value("Investigation retry budget exhausted"));
    }

    @Test
    void serviceTokenCanReadIpHistory() throws Exception {
        when(redisAlertState.getIpHistory("10.0.0.1")).thenReturn(
                new RedisAlertState.IpHistory(
                        "10.0.0.1", 3, Instant.parse("2026-12-06T12:00:00Z"),
                        java.util.List.of("alert-1")));

        mockMvc.perform(get("/api/ip-history/10.0.0.1")
                        .header("X-Service-Token", "test-investigation-token-0123456789"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.srcIp").value("10.0.0.1"))
                .andExpect(jsonPath("$.rollingCount").value(3))
                .andExpect(jsonPath("$.alertIds[0]").value("alert-1"));
    }
}
