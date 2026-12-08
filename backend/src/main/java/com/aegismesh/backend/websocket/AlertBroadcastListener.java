package com.aegismesh.backend.websocket;

import com.aegismesh.backend.alert.AlertService.AlertPersistedEvent;
import com.aegismesh.backend.alert.dto.AlertResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.event.TransactionPhase;

/**
 * Broadcasts newly persisted alerts to STOMP subscribers on
 * {@code /topic/alerts}. Runs AFTER_COMMIT so clients never see an alert that
 * a rolled-back transaction would have removed.
 */
@Component
public class AlertBroadcastListener {

    public static final String ALERTS_TOPIC_PREFIX = "/topic/tenants/";
    public static final String ALERTS_TOPIC_SUFFIX = "/alerts";

    private static final Logger log = LoggerFactory.getLogger(AlertBroadcastListener.class);

    private final SimpMessagingTemplate messagingTemplate;

    public AlertBroadcastListener(SimpMessagingTemplate messagingTemplate) {
        this.messagingTemplate = messagingTemplate;
    }

    public static String topicFor(String tenantId) {
        return ALERTS_TOPIC_PREFIX + tenantId + ALERTS_TOPIC_SUFFIX;
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAlertPersisted(AlertPersistedEvent event) {
        AlertResponse payload = AlertResponse.from(event.alert());
        String tenant = event.alert().getTenantId() != null
                ? event.alert().getTenantId()
                : com.aegismesh.backend.tenant.TenantContext.get();
        String destination = topicFor(tenant);
        try {
            messagingTemplate.convertAndSend(destination, payload);
            log.debug("Broadcast alert {} to {}", payload.alertId(), destination);
        } catch (Exception ex) {
            // A failed broadcast must not affect persistence.
            log.warn("WebSocket broadcast failed for alert {}: {}",
                    payload.alertId(), ex.getMessage());
        }
    }
}
