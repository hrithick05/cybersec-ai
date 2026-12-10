package com.aegismesh.backend.incident.dto;

import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.alert.dto.AlertResponse;
import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.IncidentStatus;
import java.time.Instant;
import java.util.List;

public record IncidentResponse(
        Long id,
        String incidentId,
        String title,
        String summary,
        Severity severity,
        IncidentStatus status,
        double confidence,
        int alertCount,
        String srcIp,
        Instant firstSeen,
        Instant lastSeen,
        Instant createdAt,
        Instant updatedAt,
        List<AlertResponse> alerts,
        String analysis,
        String mitreTechnique,
        String tactic,
        Double analysisConfidence,
        boolean analysisPending,
        String analysisError,
        String severityJustification,
        List<String> evidence,
        String agentTrace
) {
    public static IncidentResponse from(Incident incident) {
        return from(incident, false);
    }

    public static IncidentResponse from(Incident incident, boolean includeAlerts) {
        List<Alert> linked = List.copyOf(incident.getAlerts());
        Instant first = incident.getFirstSeen() != null
                ? incident.getFirstSeen()
                : linked.stream().map(Alert::getAlertTimestamp).min(Instant::compareTo).orElse(null);
        Instant last = incident.getLastSeen() != null
                ? incident.getLastSeen()
                : linked.stream().map(Alert::getAlertTimestamp).max(Instant::compareTo).orElse(null);
        int alertCount = incident.getAlertCount() > 0 ? incident.getAlertCount() : linked.size();
        String srcIp = incident.getSrcIp();
        if (srcIp == null) {
            srcIp = linked.stream().map(Alert::getSrcIp).distinct().limit(2).count() == 1
                    ? linked.get(0).getSrcIp()
                    : null;
        }
        return new IncidentResponse(
                incident.getId(),
                incident.publicId(),
                incident.getTitle(),
                incident.getSummary(),
                incident.getSeverity(),
                incident.getStatus(),
                incident.getConfidence(),
                alertCount,
                srcIp,
                first,
                last,
                incident.getCreatedAt(),
                incident.getUpdatedAt(),
                includeAlerts ? linked.stream().map(AlertResponse::from).toList() : List.of(),
                incident.getAnalysis(),
                incident.getMitreTechnique(),
                incident.getTactic(),
                incident.getAnalysisConfidence(),
                incident.isAnalysisPending(),
                incident.getAnalysisError(),
                incident.getSeverityJustification(),
                incident.getAnalysisEvidence(),
                incident.getAgentTrace()
        );
    }
}
