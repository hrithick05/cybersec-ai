package com.aegismesh.backend.report;

import com.aegismesh.backend.incident.Incident;
import java.time.Instant;

public record ReportResponse(
        Long id,
        Long incidentId,
        String incidentPublicId,
        String incidentTitle,
        String incidentStatus,
        String severity,
        Instant createdAt,
        ReportContent report
) {
    public static ReportResponse from(IncidentReport stored, ReportContent content) {
        Incident incident = stored.getIncident();
        return new ReportResponse(
                stored.getId(),
                incident.getId(),
                incident.publicId(),
                incident.getTitle(),
                incident.getStatus().name(),
                incident.getSeverity().name(),
                stored.getCreatedAt(),
                content
        );
    }
}
