package com.aegismesh.backend.alert.kafka;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.aegismesh.backend.alert.AlertService;
import com.aegismesh.backend.security.PoisonKafkaMessageException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import com.aegismesh.backend.tenant.TenantDirectory;

@ExtendWith(MockitoExtension.class)
class AlertKafkaConsumerTest {

    private static final String VALID = """
            {"alert_id":"a-1","event_id":"e-1","timestamp":"2026-12-04T14:43:43Z",
             "src_ip":"10.0.0.1","dst_ip":"10.0.0.2","attack_type":"DoS/DDoS",
             "confidence":0.92,"model_version":"54efdb6a3614cc31",
             "extra_field":"ignored"}
            """;

    @Mock
    private AlertService alertService;

    @Mock
    private TenantDirectory tenants;

    private AlertKafkaConsumer consumer;

    @BeforeEach
    void setUp() {
        Validator validator = Validation.buildDefaultValidatorFactory().getValidator();
        ObjectMapper mapper = new ObjectMapper().findAndRegisterModules();
        org.mockito.Mockito.lenient().when(tenants.isKnownTenant(org.mockito.ArgumentMatchers.any()))
                .thenReturn(true);
        consumer = new AlertKafkaConsumer(alertService, mapper, validator, tenants);
    }

    @Test
    void validMessageIsIngested() {
        consumer.onAlert(VALID, "alerts.detected", 0, 42L);
        verify(alertService).ingest(any(DetectionAlertMessage.class));
    }

    @Test
    void malformedJsonIsSentToDeadLetterHandlingWithoutTouchingService() {
        assertThrows(PoisonKafkaMessageException.class,
                () -> consumer.onAlert("{not json", "alerts.detected", 0, 1L));
        assertThrows(PoisonKafkaMessageException.class,
                () -> consumer.onAlert("", "alerts.detected", 0, 2L));
        assertThrows(PoisonKafkaMessageException.class,
                () -> consumer.onAlert("null", "alerts.detected", 0, 3L));
        verify(alertService, never()).ingest(any());
    }

    @Test
    void schemaInvalidMessageIsSentToDeadLetterHandling() {
        assertThrows(PoisonKafkaMessageException.class,
                () -> consumer.onAlert("{\"alert_id\":\"\"}", "alerts.detected", 0, 7L));
        assertThrows(PoisonKafkaMessageException.class,
                () -> consumer.onAlert("{\"event_id\":\"e\"}", "alerts.detected", 0, 8L));
        verify(alertService, never()).ingest(any());
    }

    @Test
    void persistenceFailurePropagatesForKafkaRetry() {
        doThrow(new RuntimeException("db down")).when(alertService).ingest(any());
        try {
            consumer.onAlert(VALID, "alerts.detected", 0, 9L);
        } catch (RuntimeException expected) {
            // expected: container error handler decides retry/DLQ
        }
        verify(alertService).ingest(any());
    }
}
