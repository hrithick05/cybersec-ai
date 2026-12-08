package com.aegismesh.backend.alert;

import com.aegismesh.backend.tenant.TenantContext;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import org.hibernate.annotations.TenantId;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;

@Entity
@Table(
        name = "alerts",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_alerts_tenant_alert_id",
                columnNames = {"tenant_id", "alert_id"}),
        indexes = {
            @Index(name = "idx_alerts_status", columnList = "status"),
            @Index(name = "idx_alerts_severity", columnList = "severity"),
            @Index(name = "idx_alerts_created_at", columnList = "created_at"),
            @Index(name = "idx_alerts_attack_type", columnList = "attack_type")
        }
)
public class Alert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @TenantId
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId = TenantContext.get();

    @Column(name = "alert_id", nullable = false, length = 64)
    private String alertId;

    @Column(name = "event_id", nullable = false, length = 64)
    private String eventId;

    @Column(name = "alert_timestamp", nullable = false)
    private Instant alertTimestamp;

    @Column(name = "src_ip", nullable = false, length = 45)
    private String srcIp;

    @Column(name = "dst_ip", nullable = false, length = 45)
    private String dstIp;

    @Column(name = "attack_type", nullable = false, length = 64)
    private String attackType;

    @Column(name = "confidence", nullable = false)
    private double confidence;

    @Column(name = "occurrence_count", nullable = false, columnDefinition = "integer not null default 1")
    private int occurrenceCount = 1;

    @Column(name = "last_seen")
    private Instant lastSeen;

    @Column(name = "model_version", length = 64)
    private String modelVersion;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 16)
    private Severity severity;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private AlertStatus status = AlertStatus.NEW;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    protected Alert() {
    }

    public Alert(
            String alertId,
            String eventId,
            Instant alertTimestamp,
            String srcIp,
            String dstIp,
            String attackType,
            double confidence,
            String modelVersion,
            Severity severity
    ) {
        this.alertId = alertId;
        this.eventId = eventId;
        this.alertTimestamp = alertTimestamp;
        this.lastSeen = alertTimestamp;
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.attackType = attackType;
        this.confidence = confidence;
        this.modelVersion = modelVersion;
        this.severity = severity;
    }

    public Long getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getAlertId() {
        return alertId;
    }

    public String getEventId() {
        return eventId;
    }

    public Instant getAlertTimestamp() {
        return alertTimestamp;
    }

    public String getSrcIp() {
        return srcIp;
    }

    public String getDstIp() {
        return dstIp;
    }

    public String getAttackType() {
        return attackType;
    }

    public double getConfidence() {
        return confidence;
    }

    public int getOccurrenceCount() {
        return occurrenceCount;
    }

    public Instant getLastSeen() {
        return lastSeen == null ? alertTimestamp : lastSeen;
    }

    public void mergeOccurrence(Instant timestamp, double confidence, Severity severity) {
        occurrenceCount++;
        if (lastSeen == null || timestamp.isAfter(lastSeen)) {
            lastSeen = timestamp;
        }
        if (confidence > this.confidence) {
            this.confidence = confidence;
        }
        if (severity.ordinal() < this.severity.ordinal()) {
            this.severity = severity;
        }
    }

    public String getModelVersion() {
        return modelVersion;
    }

    public Severity getSeverity() {
        return severity;
    }

    public AlertStatus getStatus() {
        return status;
    }

    public void setStatus(AlertStatus status) {
        this.status = status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
