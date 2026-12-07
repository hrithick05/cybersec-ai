package com.aegismesh.backend.alert;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.aegismesh.backend.alert.kafka.DetectionAlertMessage;
import com.aegismesh.backend.incident.IncidentService;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;

class AlertServiceTest {

    private AlertRepository repository;
    private ApplicationEventPublisher publisher;
    private RedisAlertState redisState;
    private IncidentService incidentService;
    private AlertService service;

    @BeforeEach
    void setUp() {
        repository = mock(AlertRepository.class);
        publisher = mock(ApplicationEventPublisher.class);
        redisState = mock(RedisAlertState.class);
        incidentService = mock(IncidentService.class);
        service = new AlertService(repository, publisher, redisState, incidentService);
    }

    private DetectionAlertMessage message(String alertId, double confidence) {
        return new DetectionAlertMessage(
                alertId, "evt-" + alertId,
                Instant.parse("2026-12-04T14:43:43Z"),
                "10.0.0.1", "10.0.0.2", "DoS/DDoS", confidence, "v1");
    }

    @Test
    void newAlertIsPersistedWithDerivedSeverityAndEventPublished() {
        when(repository.existsByAlertId("a-1")).thenReturn(false);
        when(redisState.claimDeduplication("10.0.0.1", "DoS/DDoS", "a-1"))
                .thenReturn(true);
        when(repository.saveAndFlush(any(Alert.class))).thenAnswer(inv -> inv.getArgument(0));

        AlertService.IngestResult result = service.ingest(message("a-1", 0.93));

        assertThat(result.created()).isTrue();
        assertThat(result.alert().getSeverity()).isEqualTo(Severity.CRITICAL);
        assertThat(result.alert().getStatus()).isEqualTo(AlertStatus.NEW);
        verify(publisher).publishEvent(any(AlertService.AlertPersistedEvent.class));
        verify(incidentService).correlateAlert(result.alert());
    }

    @Test
    void duplicateAlertIdReturnsExistingWithoutRepublishing() {
        Alert existing = new Alert("dup", "e", Instant.now(),
                "1", "2", "Recon", 0.8, "v", Severity.HIGH);
        when(repository.existsByAlertId("dup")).thenReturn(true);
        when(repository.findByAlertId("dup")).thenReturn(Optional.of(existing));

        AlertService.IngestResult result = service.ingest(message("dup", 0.8));

        assertThat(result.created()).isFalse();
        assertThat(result.alert()).isSameAs(existing);
        verify(repository, never()).saveAndFlush(any());
        verify(publisher, never()).publishEvent(any());
    }

    @Test
    void severityBoundaries() {
        assertThat(Severity.fromConfidence(0.9)).isEqualTo(Severity.CRITICAL);
        assertThat(Severity.fromConfidence(0.75)).isEqualTo(Severity.HIGH);
        assertThat(Severity.fromConfidence(0.5)).isEqualTo(Severity.MEDIUM);
        assertThat(Severity.fromConfidence(0.49)).isEqualTo(Severity.LOW);
    }
}
