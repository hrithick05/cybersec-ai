package com.aegismesh.backend.incident;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Duration;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

@Component
public class InvestigationDispatcher {

    private final RestTemplate restTemplate;
    private final RestTemplate diagnosticsTemplate;
    private final String aiBaseUrl;
    private final String serviceToken;

    public InvestigationDispatcher(
            RestTemplateBuilder builder,
            @Value("${app.ai-service.base-url:http://localhost:8000}") String aiBaseUrl,
            @Value("${app.auth.service-token:}") String serviceToken
    ) {
        this.restTemplate = builder
                .connectTimeout(Duration.ofSeconds(5))
                .readTimeout(Duration.ofMinutes(5))
                .build();
        this.diagnosticsTemplate = builder
                .connectTimeout(Duration.ofSeconds(2))
                .readTimeout(Duration.ofSeconds(5))
                .build();
        this.aiBaseUrl = aiBaseUrl.replaceAll("/+$", "");
        this.serviceToken = serviceToken;
    }

    public JsonNode retry(long incidentId) {
        return retry(incidentId,
                com.aegismesh.backend.tenant.TenantContext.get());
    }

    public JsonNode retry(long incidentId, String tenantId) {
        if (serviceToken == null || serviceToken.length() < 32
                || serviceToken.isBlank()
                || !serviceToken.equals(serviceToken.trim())) {
            throw new IllegalStateException(
                    "INVESTIGATION_SERVICE_TOKEN must contain at least 32 characters");
        }
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set("X-Service-Token", serviceToken);
        headers.set("X-Incident-ID", Long.toString(incidentId));
        headers.set("X-Correlation-ID", Long.toString(incidentId));
        if (tenantId != null) {
            headers.set("X-Tenant-Id", tenantId);
        }
        return restTemplate.postForObject(
                aiBaseUrl + "/investigate",
                new HttpEntity<>(Map.of("incident_id", incidentId), headers),
                JsonNode.class
        );
    }

    public JsonNode agentStatus() {
        return diagnosticsTemplate.getForObject(aiBaseUrl + "/agent/status", JsonNode.class);
    }

    public JsonNode models() {
        return diagnosticsTemplate.getForObject(aiBaseUrl + "/models", JsonNode.class);
    }

    public JsonNode coverage(String tenantId) {
        String url = aiBaseUrl + "/coverage";
        if (tenantId != null && !tenantId.isBlank()) {
            url += "?tenant=" + java.net.URLEncoder.encode(
                    tenantId, java.nio.charset.StandardCharsets.UTF_8);
        }
        return diagnosticsTemplate.getForObject(url, JsonNode.class);
    }
}
