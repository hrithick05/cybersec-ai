package com.aegismesh.backend.report;

import com.aegismesh.backend.incident.Incident;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;

@Entity
@Table(
        name = "reports",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_reports_incident_id",
                columnNames = "incident_id")
)
public class IncidentReport {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "incident_id", nullable = false)
    private Incident incident;

    @Lob
    @Column(name = "report_json", nullable = false)
    private String reportJson;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected IncidentReport() {
    }

    public IncidentReport(Incident incident, String reportJson) {
        this.incident = incident;
        this.reportJson = reportJson;
    }

    public void updateReportJson(String reportJson) {
        this.reportJson = reportJson;
    }

    public Long getId() {
        return id;
    }

    public Incident getIncident() {
        return incident;
    }

    public String getReportJson() {
        return reportJson;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
