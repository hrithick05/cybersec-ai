package com.aegismesh.backend.tenant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "organizations")
public class Organization {

    public static final String DEFAULT_SLUG = "default";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "slug", nullable = false, unique = true, length = 64)
    private String slug;

    @Column(name = "name", nullable = false, length = 128)
    private String name;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "response_adapter_mode", nullable = false, length = 16)
    private String responseAdapterMode = "SIMULATED";

    @Column(name = "enabled_response_actions", nullable = false, length = 255)
    private String enabledResponseActions = "BLOCK_IP";

    @Column(name = "real_response_enabled", nullable = false)
    private boolean realResponseEnabled = false;

    @Column(name = "real_response_allowed_cidrs", columnDefinition = "TEXT")
    private String realResponseAllowedCidrs;

    @Column(name = "response_block_ttl_seconds", nullable = false)
    private int responseBlockTtlSeconds = 3600;

    protected Organization() {
    }

    public Organization(String slug, String name) {
        this.slug = slug;
        this.name = name;
    }

    public Long getId() {
        return id;
    }

    public String getSlug() {
        return slug;
    }

    public String getName() {
        return name;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public String getResponseAdapterMode() {
        return responseAdapterMode;
    }

    public String getEnabledResponseActions() {
        return enabledResponseActions;
    }

    public boolean isRealResponseEnabled() {
        return realResponseEnabled;
    }

    public String getRealResponseAllowedCidrs() {
        return realResponseAllowedCidrs;
    }

    public int getResponseBlockTtlSeconds() {
        return responseBlockTtlSeconds;
    }

    public void setResponseAdapterMode(String responseAdapterMode) {
        this.responseAdapterMode = responseAdapterMode;
    }

    public void setEnabledResponseActions(String enabledResponseActions) {
        this.enabledResponseActions = enabledResponseActions;
    }

    public void setRealResponseEnabled(boolean realResponseEnabled) {
        this.realResponseEnabled = realResponseEnabled;
    }

    public void setRealResponseAllowedCidrs(String realResponseAllowedCidrs) {
        this.realResponseAllowedCidrs = realResponseAllowedCidrs;
    }

    public void setResponseBlockTtlSeconds(int responseBlockTtlSeconds) {
        this.responseBlockTtlSeconds = responseBlockTtlSeconds;
    }
}
