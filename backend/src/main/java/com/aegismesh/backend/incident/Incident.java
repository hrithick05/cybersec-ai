package com.aegismesh.backend.incident;

import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.tenant.TenantContext;
import jakarta.persistence.Column;
import org.hibernate.annotations.TenantId;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinTable;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

@Entity
@Table(
        name = "incidents",
        indexes = {
            @Index(name = "idx_incidents_status", columnList = "status"),
            @Index(name = "idx_incidents_severity", columnList = "severity"),
            @Index(name = "idx_incidents_created_at", columnList = "created_at"),
            @Index(name = "idx_incidents_src_status_last_seen",
                    columnList = "src_ip,status,last_seen")
        }
)
public class Incident {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @TenantId
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId = TenantContext.get();

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Column(name = "summary", columnDefinition = "TEXT")
    private String summary;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 16)
    private Severity severity;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private IncidentStatus status = IncidentStatus.OPEN;

    @Column(name = "confidence", nullable = false)
    private double confidence;

    @Column(name = "src_ip", length = 45)
    private String srcIp;

    @Column(name = "alert_count", nullable = false, columnDefinition = "integer not null default 0")
    private int alertCount;

    @Column(name = "first_seen")
    private Instant firstSeen;

    @Column(name = "last_seen")
    private Instant lastSeen;

    @Column(name = "analysis", columnDefinition = "TEXT")
    private String analysis;

    @Column(name = "mitre_technique", length = 32)
    private String mitreTechnique;

    @Column(name = "tactic", length = 64)
    private String tactic;

    @Column(name = "analysis_confidence")
    private Double analysisConfidence;

    @Column(name = "analysis_pending", nullable = false)
    private boolean analysisPending;

    @Column(name = "analysis_error", columnDefinition = "TEXT")
    private String analysisError;

    @Column(name = "severity_justification", length = 500)
    private String severityJustification;

    @Convert(converter = StringListJsonConverter.class)
    @Column(name = "analysis_evidence", columnDefinition = "TEXT")
    private List<String> analysisEvidence = new ArrayList<>();

    @Column(name = "agent_trace", columnDefinition = "TEXT")
    private String agentTrace;

    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(
            name = "incident_alerts",
            joinColumns = @JoinColumn(name = "incident_id"),
            inverseJoinColumns = @JoinColumn(name = "alert_id")
    )
    private Set<Alert> alerts = new LinkedHashSet<>();

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    protected Incident() {
    }

    public Incident(String title, String summary, Severity severity, double confidence) {
        this.title = title;
        this.summary = summary;
        this.severity = severity;
        this.confidence = confidence;
    }

    /** Public identifier shown in the UI and API, e.g. INC-0007. */
    public String publicId() {
        return "INC-" + String.format("%04d", id);
    }

    public void touch() {
        this.updatedAt = Instant.now();
    }

    public Long getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getTitle() {
        return title;
    }

    public String getSummary() {
        return summary;
    }

    public Severity getSeverity() {
        return severity;
    }

    public void setSeverity(Severity severity) {
        this.severity = severity;
    }

    public IncidentStatus getStatus() {
        return status;
    }

    public void setStatus(IncidentStatus status) {
        this.status = status;
        touch();
    }

    public double getConfidence() {
        return confidence;
    }

    public void setConfidence(double confidence) {
        this.confidence = confidence;
    }

    public Set<Alert> getAlerts() {
        return alerts;
    }

    public void addAlert(Alert alert) {
        if (this.alerts.add(alert)) {
            alertCount += alert.getOccurrenceCount();
            updateSeen(alert.getAlertTimestamp());
            updateSeen(alert.getLastSeen());
            touch();
        }
    }

    public void recordAlertOccurrence(Alert alert, Instant timestamp) {
        alerts.add(alert);
        alertCount++;
        updateSeen(timestamp);
        touch();
    }

    public String getSrcIp() {
        return srcIp;
    }

    public void setSrcIp(String srcIp) {
        this.srcIp = srcIp;
    }

    public int getAlertCount() {
        return alertCount;
    }

    public Instant getFirstSeen() {
        return firstSeen;
    }

    public Instant getLastSeen() {
        return lastSeen;
    }

    public String getAnalysis() {
        return analysis;
    }

    public void setAnalysis(String analysis) {
        this.analysis = analysis;
        touch();
    }

    public String getMitreTechnique() {
        return mitreTechnique;
    }

    public void setMitreTechnique(String mitreTechnique) {
        this.mitreTechnique = mitreTechnique;
    }

    public String getTactic() {
        return tactic;
    }

    public void setTactic(String tactic) {
        this.tactic = tactic;
    }

    public Double getAnalysisConfidence() {
        return analysisConfidence;
    }

    public boolean isAnalysisPending() {
        return analysisPending;
    }

    public void setAnalysisPending(boolean analysisPending) {
        this.analysisPending = analysisPending;
        if (!analysisPending) {
            this.analysisError = null;
        }
        touch();
    }

    public String getAnalysisError() {
        return analysisError;
    }

    public void setAnalysisError(String analysisError) {
        this.analysisError = analysisError;
        touch();
    }

    public void setAnalysisConfidence(Double analysisConfidence) {
        this.analysisConfidence = analysisConfidence;
    }

    public String getSeverityJustification() {
        return severityJustification;
    }

    public void setSeverityJustification(String severityJustification) {
        this.severityJustification = severityJustification;
    }

    public List<String> getAnalysisEvidence() {
        return List.copyOf(analysisEvidence);
    }

    public void setAnalysisEvidence(List<String> analysisEvidence) {
        this.analysisEvidence = analysisEvidence == null
                ? new ArrayList<>() : new ArrayList<>(analysisEvidence);
    }

    public String getAgentTrace() {
        return agentTrace;
    }

    public void setAgentTrace(String agentTrace) {
        this.agentTrace = agentTrace;
    }

    private void updateSeen(Instant timestamp) {
        if (firstSeen == null || timestamp.isBefore(firstSeen)) {
            firstSeen = timestamp;
        }
        if (lastSeen == null || timestamp.isAfter(lastSeen)) {
            lastSeen = timestamp;
        }
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
