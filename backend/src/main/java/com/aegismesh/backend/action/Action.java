package com.aegismesh.backend.action;

import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.StringListJsonConverter;
import com.aegismesh.backend.tenant.TenantContext;
import jakarta.persistence.Column;
import org.hibernate.annotations.TenantId;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;

@Entity
@Table(
        name = "proposed_actions",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_proposed_actions_tenant_proposal",
                columnNames = {"tenant_id", "proposal_id"}),
        indexes = {
            @Index(name = "idx_proposed_actions_status", columnList = "status"),
            @Index(name = "idx_proposed_actions_created_at", columnList = "created_at")
        }
)
public class Action {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @TenantId
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId = TenantContext.get();

    @Column(name = "proposal_id", length = 64)
    private String proposalId;

    @ManyToOne
    @JoinColumn(name = "incident_id")
    private Incident incident;

    @Enumerated(EnumType.STRING)
    @Column(name = "action_type", nullable = false, length = 32)
    private ActionType actionType;

    @Column(name = "target", nullable = false, length = 255)
    private String target;

    @Column(name = "tier", length = 64)
    private String tier;

    @Column(name = "blast_radius", columnDefinition = "TEXT")
    private String blastRadius;

    @Column(name = "reason", columnDefinition = "TEXT")
    private String reason;

    @Column(name = "risk", columnDefinition = "TEXT")
    private String risk;

    @Convert(converter = StringListJsonConverter.class)
    @Column(name = "alternatives", columnDefinition = "TEXT")
    private java.util.List<String> alternatives = new java.util.ArrayList<>();

    @Column(name = "critic_verdict", columnDefinition = "TEXT")
    private String criticVerdict;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private ActionStatus status = ActionStatus.PENDING;

    @Column(name = "decision_comment", columnDefinition = "TEXT")
    private String decisionComment;

    @Column(name = "decided_by", length = 128)
    private String decidedBy;

    @Column(name = "decided_at")
    private Instant decidedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    @Column(name = "adapter_mode", length = 16)
    private String adapterMode;

    @Column(name = "before_state", columnDefinition = "TEXT")
    private String beforeState;

    @Column(name = "after_state", columnDefinition = "TEXT")
    private String afterState;

    @Column(name = "rollback_payload", columnDefinition = "TEXT")
    private String rollbackPayload;

    @Column(name = "rollback_path", columnDefinition = "TEXT")
    private String rollbackPath;

    @Column(name = "expires_at")
    private Instant expiresAt;

    @Column(name = "execution_status", length = 32)
    private String executionStatus;

    protected Action() {
    }

    public Action(ActionType actionType, String target) {
        this.actionType = actionType;
        this.target = target;
    }

    /** Public identifier shown in the UI and API, e.g. ACT-0003. */
    public String publicId() {
        return "ACT-" + String.format("%04d", id);
    }

    public String getProposalId() {
        return proposalId;
    }

    public void setProposalId(String proposalId) {
        this.proposalId = proposalId;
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

    public void setIncident(Incident incident) {
        this.incident = incident;
    }

    public ActionType getActionType() {
        return actionType;
    }

    public String getTarget() {
        return target;
    }

    public String getTier() {
        return tier;
    }

    public void setTier(String tier) {
        this.tier = tier;
    }

    public String getBlastRadius() {
        return blastRadius;
    }

    public void setBlastRadius(String blastRadius) {
        this.blastRadius = blastRadius;
    }

    public String getReason() {
        return reason;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }

    public String getRisk() {
        return risk;
    }

    public void setRisk(String risk) {
        this.risk = risk;
    }

    public java.util.List<String> getAlternatives() {
        return java.util.List.copyOf(alternatives);
    }

    public void setAlternatives(java.util.List<String> alternatives) {
        this.alternatives = alternatives == null
                ? new java.util.ArrayList<>() : new java.util.ArrayList<>(alternatives);
    }

    public String getCriticVerdict() {
        return criticVerdict;
    }

    public void setCriticVerdict(String criticVerdict) {
        this.criticVerdict = criticVerdict;
    }

    public ActionStatus getStatus() {
        return status;
    }

    public void setStatus(ActionStatus status) {
        this.status = status;
        this.updatedAt = Instant.now();
    }

    public String getDecisionComment() {
        return decisionComment;
    }

    public void setDecisionComment(String decisionComment) {
        this.decisionComment = decisionComment;
    }

    public String getDecidedBy() {
        return decidedBy;
    }

    public void setDecidedBy(String decidedBy) {
        this.decidedBy = decidedBy;
    }

    public Instant getDecidedAt() {
        return decidedAt;
    }

    public void setDecidedAt(Instant decidedAt) {
        this.decidedAt = decidedAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public String getAdapterMode() { return adapterMode; }
    public void setAdapterMode(String adapterMode) { this.adapterMode = adapterMode; }
    public String getBeforeState() { return beforeState; }
    public void setBeforeState(String beforeState) { this.beforeState = beforeState; }
    public String getAfterState() { return afterState; }
    public void setAfterState(String afterState) { this.afterState = afterState; }
    public String getRollbackPayload() { return rollbackPayload; }
    public void setRollbackPayload(String rollbackPayload) { this.rollbackPayload = rollbackPayload; }
    public String getRollbackPath() { return rollbackPath; }
    public void setRollbackPath(String rollbackPath) { this.rollbackPath = rollbackPath; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public String getExecutionStatus() { return executionStatus; }
    public void setExecutionStatus(String executionStatus) { this.executionStatus = executionStatus; }
}
