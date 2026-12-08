package com.aegismesh.backend.websocket;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.AlertService.AlertPersistedEvent;
import com.aegismesh.backend.alert.AlertStatus;
import com.aegismesh.backend.alert.Severity;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.messaging.simp.SimpMessagingTemplate;

class AlertBroadcastListenerTest {

    @Test
    void broadcastsPersistedAlertToTopic() {
        SimpMessagingTemplate template = mock(SimpMessagingTemplate.class);
        AlertBroadcastListener listener = new AlertBroadcastListener(template);

        Alert alert = new Alert("a-1", "e-1", Instant.parse("2026-12-04T00:00:00Z"),
                "10.0.0.1", "10.0.0.2", "Recon", 0.8, "v1", Severity.HIGH);
        listener.onAlertPersisted(new AlertPersistedEvent(listener, alert));

        verify(template).convertAndSend(
                eq("/topic/tenants/default/alerts"),
                org.mockito.ArgumentMatchers.<Object>argThat(payload ->
                        payload instanceof com.aegismesh.backend.alert.dto.AlertResponse r
                                && r.alertId().equals("a-1")
                                && r.status() == AlertStatus.NEW));
    }
}
