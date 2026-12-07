package com.aegismesh.backend.alert;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.aegismesh.backend.alert.kafka.DetectionAlertMessage;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.dao.DataIntegrityViolationException;

@DataJpaTest
class AlertRepositoryTest {

    @Autowired
    private AlertRepository repository;

    private Alert alert(String alertId) {
        return new Alert(
                alertId, "evt-" + alertId,
                Instant.parse("2026-12-04T14:43:43Z"),
                "10.0.0.1", "10.0.0.2", "DoS/DDoS", 0.92,
                "54efdb6a3614cc31", Severity.HIGH);
    }

    @Test
    void persistsAndFindsByAlertId() {
        Alert saved = repository.saveAndFlush(alert("a-1"));
        assertThat(saved.getId()).isNotNull();
        assertThat(repository.existsByAlertId("a-1")).isTrue();
        assertThat(repository.findByAlertId("a-1")).isPresent();
    }

    @Test
    void duplicateAlertIdViolatesUniqueConstraint() {
        repository.saveAndFlush(alert("dup-1"));
        assertThatThrownBy(() -> repository.saveAndFlush(alert("dup-1")))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void countsByStatusAndSeverity() {
        repository.saveAndFlush(alert("s-1"));
        assertThat(repository.countByStatus()).isNotEmpty();
        assertThat(repository.countBySeverity()).isNotEmpty();
    }

    @Test
    void messageDtoMapsToEntityFields() {
        DetectionAlertMessage message = new DetectionAlertMessage(
                "m-1", "e-1", Instant.parse("2026-12-04T00:00:00Z"),
                "1.2.3.4", "5.6.7.8", "Botnet", 0.95, "v9");
        Alert alert = new Alert(
                message.alert_id(), message.event_id(), message.timestamp(),
                message.src_ip(), message.dst_ip(), message.attack_type(),
                message.confidence(), message.model_version(),
                Severity.fromConfidence(message.confidence()));
        assertThat(alert.getSeverity()).isEqualTo(Severity.CRITICAL);
        assertThat(alert.getStatus()).isEqualTo(AlertStatus.NEW);
    }
}
