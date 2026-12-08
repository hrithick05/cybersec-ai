package com.aegismesh.backend.action;

import com.aegismesh.backend.tenant.TenantContext;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import org.hibernate.annotations.TenantId;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;

@Entity
@Table(
        name = "blocked_ips",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_blocked_ips_action_id", columnNames = "action_id"),
        indexes = @Index(name = "idx_blocked_ips_created_at", columnList = "created_at")
)
public class BlockedIp {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @TenantId
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId = TenantContext.get();

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "action_id", nullable = false)
    private Action action;

    @Column(name = "target", nullable = false, length = 45)
    private String target;

    @Column(name = "mode", nullable = false, length = 16)
    private String mode = "SIMULATED";

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    protected BlockedIp() {
    }

    public BlockedIp(Action action) {
        this.action = action;
        this.target = action.getTarget();
    }

    public Long getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public Action getAction() {
        return action;
    }

    public String getTarget() {
        return target;
    }

    public String getMode() {
        return mode;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
