package com.aegismesh.backend.report;

import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.IncidentRepository;
import com.aegismesh.backend.incident.IncidentStatus;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.transaction.Transactional;
import java.util.List;
import java.util.Optional;
import org.springframework.stereotype.Service;

@Service
public class ReportService {

    private final IncidentRepository incidents;
    private final IncidentReportRepository reports;
    private final ObjectMapper objectMapper;

    public ReportService(
            IncidentRepository incidents,
            IncidentReportRepository reports,
            ObjectMapper objectMapper
    ) {
        this.incidents = incidents;
        this.reports = reports;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ReportResponse save(ReportRequest request) {
        Incident incident = incidents.findByIdForUpdate(request.incidentId())
                .orElseThrow(() -> new IncidentNotFoundException(request.incidentId()));
        if (incident.getStatus() != IncidentStatus.ACTIONED
                && incident.getStatus() != IncidentStatus.INVESTIGATING) {
            throw new IncidentNotResolvedException(
                    "Report can only be saved after an action is resolved");
        }
        String json = writeJson(request.report());
        IncidentReport report = reports.findByIncident_Id(incident.getId())
                .map(existing -> {
                    existing.updateReportJson(json);
                    return existing;
                })
                .orElseGet(() -> new IncidentReport(incident, json));
        return toResponse(reports.save(report));
    }

    @Transactional
    public List<ReportResponse> list() {
        return reports.findAllByOrderByCreatedAtDesc().stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public Optional<ReportResponse> findById(long id) {
        return reports.findById(id).map(this::toResponse);
    }

    private ReportResponse toResponse(IncidentReport report) {
        try {
            ReportContent content = objectMapper.readValue(
                    report.getReportJson(), ReportContent.class);
            return ReportResponse.from(report, content);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException(
                    "Stored incident report is not valid JSON", ex);
        }
    }

    private String writeJson(ReportContent content) {
        try {
            return objectMapper.writeValueAsString(content);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Could not serialize incident report", ex);
        }
    }

    public static final class IncidentNotFoundException extends RuntimeException {
        public IncidentNotFoundException(long id) {
            super("Incident not found: " + id);
        }
    }

    public static final class IncidentNotResolvedException extends RuntimeException {
        public IncidentNotResolvedException(String message) {
            super(message);
        }
    }
}
