package com.aegismesh.backend.incident;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.slf4j.MDC;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

@Component
public class IncidentCreatedKafkaPublisher {

    private static final Logger log = LoggerFactory.getLogger(IncidentCreatedKafkaPublisher.class);

    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;
    private final String topic;

    public IncidentCreatedKafkaPublisher(
            KafkaTemplate<String, String> kafkaTemplate,
            ObjectMapper objectMapper,
            @Value("${app.kafka.incident-topic:incidents.created}") String topic
    ) {
        this.kafkaTemplate = kafkaTemplate;
        this.objectMapper = objectMapper;
        this.topic = topic;
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onIncidentCreated(IncidentCreatedEvent event) {
        withIncidentContext(event.id(), () -> publish(event));
    }

    public void publishForRetry(Incident incident) {
        IncidentCreatedEvent event = new IncidentCreatedEvent(
                incident.getId(),
                incident.publicId(),
                incident.getSrcIp(),
                incident.getTitle(),
                incident.getSeverity(),
                incident.getCreatedAt(),
                incident.getTenantId(),
                true);
        try {
            String payload = objectMapper.writeValueAsString(event);
            String key = event.srcIp() == null ? event.incidentId() : event.srcIp();
            kafkaTemplate.send(topic, key, payload)
                    .get(10, TimeUnit.SECONDS);
            log.info("Queued investigation retry for {}", event.incidentId());
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(
                    "Interrupted while publishing investigation retry", ex);
        } catch (ExecutionException | TimeoutException | JsonProcessingException ex) {
            throw new IllegalStateException(
                    "Could not publish investigation retry for " + event.incidentId(), ex);
        }
    }

    private void publish(IncidentCreatedEvent event) {
        try {
            String payload = objectMapper.writeValueAsString(event);
            String key = event.srcIp() == null ? event.incidentId() : event.srcIp();
            kafkaTemplate.send(topic, key, payload).whenComplete((result, error) -> {
                withIncidentContext(event.id(), () -> {
                    if (error != null) {
                        log.error("Failed to publish created incident {} to {}",
                                event.incidentId(), topic, error);
                    } else {
                        log.debug("Published incident {} to {}", event.incidentId(), topic);
                    }
                });
            });
        } catch (JsonProcessingException ex) {
            log.error("Failed to serialize created incident {}", event.incidentId(), ex);
        }
    }

    private static void withIncidentContext(Long incidentId, Runnable callback) {
        String oldIncidentId = MDC.get("incident_id");
        String oldCorrelationId = MDC.get("correlationId");
        String value = incidentId.toString();
        MDC.put("incident_id", value);
        MDC.put("correlationId", value);
        try {
            callback.run();
        } finally {
            restore("incident_id", oldIncidentId);
            restore("correlationId", oldCorrelationId);
        }
    }

    private static void restore(String key, String value) {
        if (value == null) {
            MDC.remove(key);
        } else {
            MDC.put(key, value);
        }
    }
}
