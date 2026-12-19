package com.aegismesh.backend.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.IncidentRepository;
import com.aegismesh.backend.incident.IncidentStatus;
import com.aegismesh.backend.security.JwtService;
import com.lowagie.text.pdf.PdfReader;
import com.lowagie.text.pdf.parser.PdfTextExtractor;
import java.nio.charset.StandardCharsets;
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
class ReportApiIntegrationTest {

    private static final String REPORT_JSON = """
            {
              "executiveSummary":"Incident INC-0001 reached ACTIONED.",
              "timeline":[
                {"timestamp":"2026-12-06T11:03:00Z","event":"Brute Force alert observed"}
              ],
              "affectedAssets":["8.8.8.8","10.0.0.10"],
              "attackDescription":"Repeated failed SSH logins.",
              "mitreMapping":{
                "techniqueId":"T1110",
                "tactic":"Credential Access",
                "rationale":"Repeated authentication failures."
              },
              "actionsTaken":["BLOCK_IP was recorded in SIMULATED mode."],
              "recommendations":[{
                "priority":"HIGH",
                "recommendation":"Review the simulated action record.",
                "rationale":"The graph state records SIMULATED mode."
              }],
              "lessonsLearned":["Retain the evidence used in this report."],
              "dataGaps":[]
            }
            """;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private IncidentReportRepository reportRepository;

    @Autowired
    private JwtService jwtService;

    private Long incidentId;
    private String adminToken;

    @BeforeEach
    void setUp() {
        reportRepository.deleteAll();
        incidentRepository.deleteAll();
        Incident incident = new Incident(
                "SSH brute force", "Repeated failed logins",
                Severity.HIGH, 0.91);
        incident.setSrcIp("8.8.8.8");
        incident.setStatus(IncidentStatus.ACTIONED);
        incidentId = incidentRepository.save(incident).getId();
        adminToken = jwtService.generateToken("admin", "ADMIN");
    }

    @Test
    void storesIdempotentlyListsViewsAndDownloadsProfessionalPdf() throws Exception {
        String request = """
                {"incidentId":%d,"report":%s}
                """.formatted(incidentId, REPORT_JSON);
        MvcResult saved = mockMvc.perform(post("/api/reports")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.report.mitreMapping.techniqueId").value("T1110"))
                .andReturn();
        long reportId = com.fasterxml.jackson.databind.json.JsonMapper.builder()
                .build()
                .readTree(saved.getResponse().getContentAsString())
                .get("id").asLong();

        mockMvc.perform(post("/api/reports")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(reportId));
        assertThat(reportRepository.count()).isEqualTo(1);

        mockMvc.perform(get("/api/reports")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].incidentId").value(incidentId.intValue()))
                .andExpect(jsonPath("$[0].incidentPublicId")
                        .value(incidentRepository.findById(incidentId)
                                .orElseThrow().publicId()));

        mockMvc.perform(get("/api/reports/" + reportId)
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.report.executiveSummary")
                        .value("Incident INC-0001 reached ACTIONED."));

        MvcResult pdf = mockMvc.perform(get("/api/reports/" + reportId + "/pdf")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_PDF))
                .andReturn();
        byte[] bytes = pdf.getResponse().getContentAsByteArray();
        assertThat(new String(bytes, 0, 5, StandardCharsets.US_ASCII))
                .isEqualTo("%PDF-");
        PdfReader reader = new PdfReader(bytes);
        String firstPage = new PdfTextExtractor(reader).getTextFromPage(1);
        assertThat(firstPage)
                .contains("Incident Response Report")
                .contains("HIGH")
                .contains("Incident timeline");
        reader.close();
    }

    @Test
    void reportCannotBeSavedBeforeActionResolution() throws Exception {
        Incident incident = incidentRepository.findById(incidentId).orElseThrow();
        incident.setStatus(IncidentStatus.PENDING_APPROVAL);
        incidentRepository.save(incident);

        String request = """
                {"incidentId":%d,"report":%s}
                """.formatted(incidentId, REPORT_JSON);
        mockMvc.perform(post("/api/reports")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isConflict());
        assertThat(reportRepository.count()).isZero();
    }

    @Test
    void storesReportsLongerThanTinyTextLimit() throws Exception {
        String executiveSummary = "A".repeat(1_000);
        String reportJson = REPORT_JSON.replace(
                "Incident INC-0001 reached ACTIONED.",
                executiveSummary);
        String request = """
                {"incidentId":%d,"report":%s}
                """.formatted(incidentId, reportJson);

        mockMvc.perform(post("/api/reports")
                        .header("X-Service-Token", "test-investigation-token-0123456789")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.report.executiveSummary")
                        .value(executiveSummary));
    }
}
