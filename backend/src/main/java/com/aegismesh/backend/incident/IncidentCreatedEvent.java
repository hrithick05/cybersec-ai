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
        String tenantId,
        boolean retry
) {
    public IncidentCreatedEvent(
            Long id,
            String incidentId,
            String srcIp,
            String title,
            Severity severity,
            Instant createdAt,
            String tenantId
    ) {
        this(id, incidentId, srcIp, title, severity, createdAt, tenantId, false);
    }
}
