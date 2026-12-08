package com.aegismesh.backend.asset;

import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.tenant.TenantContext;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;
import org.hibernate.annotations.TenantId;

/**
 * Per-tenant inventory of critical business assets. The Risk Assessment
 * agent uses the criticality of assets matching an incident's source IPs to
 * compute business impact. Tenant-scoped via the Hibernate discriminator.
 */
@Entity
@Table(
        name = "assets",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_assets_tenant_network", columnNames = {"tenant_id", "network"}),
        indexes = @Index(name = "idx_assets_tenant", columnList = "tenant_id")
)
public class Asset {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @TenantId
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId = TenantContext.get();

    @Column(name = "name", nullable = false, length = 128)
    private String name;

    /** Single IP address or CIDR range identifying the asset. */
    @Column(name = "network", nullable = false, length = 64)
    private String network;

    @Enumerated(EnumType.STRING)
    @Column(name = "criticality", nullable = false, length = 16)
    private Severity criticality = Severity.MEDIUM;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    protected Asset() {
    }

    public Asset(String name, String network, Severity criticality) {
        this.name = name;
        this.network = network;
        this.criticality = criticality;
    }

    public Long getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getNetwork() {
        return network;
    }

    public void setNetwork(String network) {
        this.network = network;
    }

    public Severity getCriticality() {
        return criticality;
    }

    public void setCriticality(Severity criticality) {
        this.criticality = criticality;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
