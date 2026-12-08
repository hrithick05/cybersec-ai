package com.aegismesh.backend.alert.kafka;

import com.aegismesh.backend.alert.AlertService;
import com.aegismesh.backend.security.PoisonKafkaMessageException;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Validator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.support.KafkaHeaders;
import org.springframework.messaging.handler.annotation.Header;
import org.springframework.messaging.handler.annotation.Payload;
import org.springframework.stereotype.Component;

/**
 * Consumes DetectionAlert JSON from the alerts topic. Poison payloads are
 * routed to the configured dead-letter topic by the container error handler.
 */
@Component
public class AlertKafkaConsumer {

    private static final Logger log = LoggerFactory.getLogger(AlertKafkaConsumer.class);

    private final AlertService alertService;
    private final ObjectMapper objectMapper;
    private final Validator validator;
    private final com.aegismesh.backend.tenant.TenantDirectory tenants;

    public AlertKafkaConsumer(
            AlertService alertService,
            ObjectMapper objectMapper,
            Validator validator,
            com.aegismesh.backend.tenant.TenantDirectory tenants
    ) {
        this.alertService = alertService;
        this.objectMapper = objectMapper;
        this.validator = validator;
        this.tenants = tenants;
    }

    @KafkaListener(
            topics = "${app.kafka.alert-topic:alerts.detected}",
            groupId = "${spring.kafka.consumer.group-id:aegismesh-backend}"
    )
    public void onAlert(
            @Payload String payload,
            @Header(KafkaHeaders.RECEIVED_TOPIC) String topic,
            @Header(KafkaHeaders.RECEIVED_PARTITION) int partition,
            @Header(KafkaHeaders.OFFSET) long offset
    ) {
        DetectionAlertMessage message;
        try {
            message = objectMapper.readValue(payload, DetectionAlertMessage.class);
        } catch (JsonProcessingException ex) {
            log.warn("Rejecting malformed alert message topic={} partition={} offset={}",
                    topic, partition, offset);
            throw new PoisonKafkaMessageException("Malformed alert event", ex);
        }
        if (message == null) {
            log.warn("Rejecting null alert payload topic={} partition={} offset={}",
                    topic, partition, offset);
            throw new PoisonKafkaMessageException("Null alert event");
        }
        var violations = validator.validate(message);
        if (!violations.isEmpty()) {
            log.warn("Rejecting schema-invalid alert message topic={} partition={} offset={}",
                    topic, partition, offset);
            throw new PoisonKafkaMessageException("Schema-invalid alert event");
        }
        if (!tenants.isKnownTenant(message.tenant_id())) {
            log.warn("Rejecting alert for unknown tenant '{}' topic={} partition={} offset={}",
                    message.tenant_id(), topic, partition, offset);
            throw new PoisonKafkaMessageException("Unknown tenant on alert event");
        }
        com.aegismesh.backend.tenant.TenantContext.set(message.tenant_id());
        try {
            alertService.ingest(message);
        } catch (Exception ex) {
            // Transient DB/Kafka-adjacent failures are logged; Spring Kafka's
            // default error handler will retry per its backoff configuration.
            log.error("Failed to persist alert from topic={} partition={} offset={}",
                    topic, partition, offset, ex);
            throw ex;
        } finally {
            com.aegismesh.backend.tenant.TenantContext.clear();
        }
    }
}
