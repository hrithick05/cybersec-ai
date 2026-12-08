package com.aegismesh.backend.incident;

import com.aegismesh.backend.alert.Severity;
import java.time.Instant;

public record IncidentCreatedEvent(
        Long id,
        String incidentId,
        String srcIp,
        String title,
        Severity severity,
        Instant createdAt,
        String tenantId
) {
}
