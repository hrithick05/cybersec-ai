package com.aegismesh.backend.audit;

import com.aegismesh.backend.tenant.TenantContext;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import java.time.Instant;
import org.hibernate.annotations.TenantId;

/**
 * Records reads of sensitive tenant resources (incidents, reports) so every
 * cross-resource access is attributable to a user, tenant, and timestamp.
 */
@Entity
@Table(
        name = "resource_access_logs",
        indexes = {
            @Index(name = "idx_resource_access_tenant", columnList = "tenant_id"),
            @Index(name = "idx_resource_access_created_at", columnList = "created_at"),
            @Index(name = "idx_resource_access_resource", columnList = "resource_type,resource_id")
        }
)
public class ResourceAccessLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @TenantId
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId = TenantContext.get();

    @Column(name = "actor", nullable = false, length = 128)
    private String actor;

    @Column(name = "resource_type", nullable = false, length = 32)
    private String resourceType;

    @Column(name = "resource_id", nullable = false, length = 64)
    private String resourceId;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    protected ResourceAccessLog() {
    }

    public ResourceAccessLog(String actor, String resourceType, String resourceId) {
        this.actor = actor;
        this.resourceType = resourceType;
        this.resourceId = resourceId;
    }

    public Long getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getActor() {
        return actor;
    }

    public String getResourceType() {
        return resourceType;
    }

    public String getResourceId() {
        return resourceId;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
