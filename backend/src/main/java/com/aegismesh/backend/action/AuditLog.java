package com.aegismesh.backend.action;

import com.aegismesh.backend.tenant.TenantContext;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import org.hibernate.annotations.TenantId;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(
        name = "audit_logs",
        indexes = {
            @Index(name = "idx_audit_logs_action", columnList = "action_id"),
            @Index(name = "idx_audit_logs_created_at", columnList = "created_at")
        }
)
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @TenantId
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId = TenantContext.get();

    @Column(name = "action_id", nullable = false)
    private Long actionId;

    @Column(name = "proposal_id", length = 64)
    private String proposalId;

    @Column(name = "incident_id")
    private Long incidentId;

    @Column(name = "event_type", nullable = false, length = 32)
    private String eventType;

    @Column(name = "action_type", nullable = false, length = 32)
    private String actionType;

    @Column(name = "target", nullable = false, length = 255)
    private String target;

    @Column(name = "decision", nullable = false, length = 16)
    private String decision;

    @Column(name = "actor", nullable = false, length = 128)
    private String actor;

    @Column(name = "comment", nullable = false, columnDefinition = "TEXT")
    private String comment;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    protected AuditLog() {
    }

    public AuditLog(Action action, String actor, String comment) {
        this.actionId = action.getId();
        this.proposalId = action.getProposalId();
        this.incidentId = action.getIncident() == null ? null : action.getIncident().getId();
        this.eventType = "ACTION_DECIDED";
        this.actionType = action.getActionType().name();
        this.target = action.getTarget();
        this.decision = action.getStatus().name();
        this.actor = actor;
        this.comment = comment;
    }

    public Long getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public Long getActionId() {
        return actionId;
    }

    public String getProposalId() {
        return proposalId;
    }

    public Long getIncidentId() {
        return incidentId;
    }

    public String getEventType() {
        return eventType;
    }

    public String getActionType() {
        return actionType;
    }

    public String getTarget() {
        return target;
    }

    public String getDecision() {
        return decision;
    }

    public String getActor() {
        return actor;
    }

    public String getComment() {
        return comment;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
