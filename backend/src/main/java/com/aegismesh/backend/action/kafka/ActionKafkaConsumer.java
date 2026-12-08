package com.aegismesh.backend.action.kafka;

import com.aegismesh.backend.action.ActionService;
import com.aegismesh.backend.action.dto.ActionProposalEvent;
import com.aegismesh.backend.security.PoisonKafkaMessageException;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Validator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.messaging.handler.annotation.Payload;
import org.springframework.stereotype.Component;

@Component
public class ActionKafkaConsumer {

    private static final Logger log = LoggerFactory.getLogger(ActionKafkaConsumer.class);

    private final ActionService actionService;
    private final ObjectMapper objectMapper;
    private final Validator validator;
    private final com.aegismesh.backend.tenant.TenantDirectory tenants;

    public ActionKafkaConsumer(
            ActionService actionService,
            ObjectMapper objectMapper,
            Validator validator,
            com.aegismesh.backend.tenant.TenantDirectory tenants
    ) {
        this.actionService = actionService;
        this.objectMapper = objectMapper;
        this.validator = validator;
        this.tenants = tenants;
    }

    @KafkaListener(
            topics = "${app.kafka.action-proposed-topic:actions.proposed}",
            groupId = "${spring.kafka.action-consumer.group-id:aegismesh-backend-actions}"
    )
    public void onActionProposal(@Payload String payload) {
        ActionProposalEvent event;
        try {
            event = objectMapper.readValue(payload, ActionProposalEvent.class);
        } catch (JsonProcessingException ex) {
            log.error("Rejecting malformed actions.proposed message", ex);
            throw new PoisonKafkaMessageException("Malformed action proposal", ex);
        } catch (IllegalArgumentException ex) {
            throw new PoisonKafkaMessageException("Invalid action proposal payload", ex);
        }
        var violations = validator.validate(event);
        if (!violations.isEmpty()) {
            log.error("Rejecting invalid actions.proposed message: {}", violations);
            throw new PoisonKafkaMessageException("Schema-invalid action proposal");
        }
        if (!tenants.isKnownTenant(event.tenantId())) {
            log.error("Rejecting action proposal {} for unknown tenant '{}'",
                    event.proposalId(), event.tenantId());
            throw new PoisonKafkaMessageException("Unknown tenant on action proposal");
        }
        com.aegismesh.backend.tenant.TenantContext.set(event.tenantId());
        try {
            actionService.propose(event);
        } catch (IllegalArgumentException ex) {
            log.error("Rejecting prohibited action proposal {}: {}",
                    event.proposalId(), ex.getMessage());
            throw new PoisonKafkaMessageException("Prohibited action proposal", ex);
        } catch (Exception ex) {
            log.error("Could not persist action proposal {}", event.proposalId(), ex);
            throw ex;
        } finally {
            com.aegismesh.backend.tenant.TenantContext.clear();
        }
    }
}
