package com.aegismesh.backend.evaluation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.AlertRepository;
import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.IncidentRepository;
import com.aegismesh.backend.report.IncidentReportRepository;
import com.aegismesh.backend.security.JwtService;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "aegismesh.evaluation.dir=${java.io.tmpdir}/aegismesh-eval-test-empty"
})
@AutoConfigureMockMvc
class EvaluationApiIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private AlertRepository alertRepository;

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private IncidentReportRepository reportRepository;

    @MockBean
    private StringRedisTemplate redisTemplate;

    private String adminToken;
    private String analystToken;

    @BeforeEach
    void setUp() {
        reportRepository.deleteAll();
        incidentRepository.deleteAll();
        alertRepository.deleteAll();
        adminToken = jwtService.generateToken("admin", "ADMIN");
        analystToken = jwtService.generateToken("analyst", "ANALYST");
    }

    private Alert evalAlert(String eventId, String srcIp) {
        return new Alert(
                "alert-" + eventId, eventId, Instant.now(),
                srcIp, "10.251.0.9", "DoS/DDoS", 0.91,
                "4b38d6b55a4e3eb1", Severity.HIGH);
    }

    @Test
    void runsRequireAuthentication() throws Exception {
        mockMvc.perform(get("/api/evaluation/runs"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/evaluation/runs/whatever"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/evaluation/runs/whatever/clear")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void analystCanListRunsAndMissingRunIs404() throws Exception {
        mockMvc.perform(get("/api/evaluation/runs")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());
        mockMvc.perform(get("/api/evaluation/runs/no-such-run")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isNotFound());
    }

    @Test
    void clearRequiresAdminRole() throws Exception {
        mockMvc.perform(post("/api/evaluation/runs/testrun/clear")
                        .header("Authorization", "Bearer " + analystToken)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminClearDeletesOnlyEvalPrefixedData() throws Exception {
        Alert evalAlert = evalAlert("eval-testrun-1", "10.250.0.1");
        Alert otherEval = evalAlert("eval-testrun-smoke-2", "10.250.0.2");
        Alert normal = evalAlert("evt-normal-1", "8.8.8.8");
        alertRepository.saveAll(java.util.List.of(evalAlert, otherEval, normal));

        Incident evalIncident = new Incident(
                "eval incident", "s", Severity.HIGH, 0.9);
        evalIncident.setSrcIp("10.250.0.1");
        evalIncident.addAlert(evalAlert);
        evalIncident.addAlert(otherEval);
        Incident normalIncident = new Incident(
                "normal incident", "s", Severity.HIGH, 0.9);
        normalIncident.setSrcIp("8.8.8.8");
        normalIncident.addAlert(normal);
        incidentRepository.saveAll(
                java.util.List.of(evalIncident, normalIncident));

        mockMvc.perform(post("/api/evaluation/runs/testrun/clear")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alerts_deleted").value(2))
                .andExpect(jsonPath("$.incidents_deleted").value(1));

        assertThat(alertRepository.findAll())
                .extracting(Alert::getEventId)
                .containsExactly("evt-normal-1");
        assertThat(incidentRepository.findAll())
                .extracting(Incident::getTitle)
                .containsExactly("normal incident");
    }
}
