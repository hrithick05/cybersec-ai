package com.aegismesh.backend.report;

import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.tenant.TenantContext;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.TenantId;
import org.hibernate.type.SqlTypes;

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

    @TenantId
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId = TenantContext.get();

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "incident_id", nullable = false)
    private Incident incident;

    @JdbcTypeCode(SqlTypes.LONGVARCHAR)
    @Column(name = "report_json", nullable = false, columnDefinition = "LONGTEXT")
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

    public String getTenantId() {
        return tenantId;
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
