package com.aegismesh.backend.alert.kafka;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;

/**
 * Wire format for messages on the {@code alerts.detected} topic. Mirrors the
 * Phase 4 Pydantic {@code DetectionAlert} schema in
 * {@code ai-service/streaming/schemas.py}; extra fields are ignored for
 * forward compatibility.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record DetectionAlertMessage(
        @NotBlank String alert_id,
        @NotBlank String event_id,
        @NotNull Instant timestamp,
        @NotBlank String src_ip,
        @NotBlank String dst_ip,
        @NotBlank String attack_type,
        double confidence,
        String model_version,
        @NotBlank String tenant_id
) {
    /** Backward-compatible constructor; defaults to the seeded tenant. */
    public DetectionAlertMessage(
            String alert_id, String event_id, Instant timestamp,
            String src_ip, String dst_ip, String attack_type,
            double confidence, String model_version
    ) {
        this(alert_id, event_id, timestamp, src_ip, dst_ip, attack_type,
                confidence, model_version,
                com.aegismesh.backend.tenant.TenantContext.DEFAULT_TENANT);
    }
}
