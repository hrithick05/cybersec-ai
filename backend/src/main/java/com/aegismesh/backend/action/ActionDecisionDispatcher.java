package com.aegismesh.backend.action;

import com.aegismesh.backend.action.dto.ActionResponse;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

@Component
public class ActionDecisionDispatcher {

    private static final Logger log = LoggerFactory.getLogger(ActionDecisionDispatcher.class);

    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;
    private final RestTemplate restTemplate;
    private final String topic;
    private final String aiBaseUrl;
    private final String serviceToken;

    public ActionDecisionDispatcher(
            KafkaTemplate<String, String> kafkaTemplate,
            ObjectMapper objectMapper,
            RestTemplateBuilder restTemplateBuilder,
            @Value("${app.kafka.action-decided-topic:actions.decided}") String topic,
            @Value("${app.ai-service.base-url:http://localhost:8000}") String aiBaseUrl,
            @Value("${app.auth.service-token:}") String serviceToken
    ) {
        this.kafkaTemplate = kafkaTemplate;
        this.objectMapper = objectMapper;
        this.restTemplate = restTemplateBuilder
                .connectTimeout(Duration.ofSeconds(5))
                .readTimeout(Duration.ofSeconds(20))
                .build();
        this.topic = topic;
        this.aiBaseUrl = aiBaseUrl.replaceAll("/+$", "");
        this.serviceToken = serviceToken;
    }

    public void dispatch(Action action) {
        if (action.getProposalId() == null) {
            return;
        }
        if (serviceToken == null || serviceToken.length() < 32
                || serviceToken.isBlank()
                || !serviceToken.equals(serviceToken.trim())) {
            throw new IllegalStateException(
                    "INVESTIGATION_SERVICE_TOKEN must contain at least 32 characters");
        }
        ActionResponse response = ActionResponse.from(action);
        try {
            Map<String, Object> event = new LinkedHashMap<>(Map.of(
                    "proposalId", response.proposalId(),
                    "incidentId", response.incidentId(),
                    "actionId", response.id(),
                    "decision", response.status().name(),
                    "comment", response.decisionComment() == null ? "" : response.decisionComment(),
                    "decidedBy", response.decidedBy() == null ? "" : response.decidedBy()
            ));
            if (response.decidedAt() != null) {
                event.put("decidedAt", response.decidedAt());
            }
            String tenantId = action.getTenantId() != null
                    ? action.getTenantId()
                    : com.aegismesh.backend.tenant.TenantContext.get();
            event.put("tenantId", tenantId);
            String payload = objectMapper.writeValueAsString(event);
            kafkaTemplate.send(topic, response.proposalId(), payload)
                    .get(10, TimeUnit.SECONDS);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Could not serialize action decision", ex);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not publish actions.decided", ex);
        }

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set("X-Service-Token", serviceToken);
        if (response.incidentId() != null) {
            String correlationId = response.incidentId().toString();
            headers.set("X-Incident-ID", correlationId);
            headers.set("X-Correlation-ID", correlationId);
        }
        headers.set("X-Tenant-Id",
                action.getTenantId() != null
                        ? action.getTenantId()
                        : com.aegismesh.backend.tenant.TenantContext.get());
        Map<String, Object> resume = new LinkedHashMap<>();
        resume.put("incident_id", response.incidentId());
        resume.put("proposal_id", response.proposalId());
        resume.put("action_id", response.id());
        resume.put("decision", response.status().name());
        resume.put("comment", response.decisionComment() == null ? "" : response.decisionComment());
        if (response.decidedAt() != null) {
            resume.put("decided_at", response.decidedAt());
        }
        restTemplate.postForEntity(
                aiBaseUrl + "/resume",
                new HttpEntity<>(resume, headers),
                String.class
        );
        log.info("Dispatched decision {} for proposal {} to investigation agent",
                response.status(), response.proposalId());
    }
}
