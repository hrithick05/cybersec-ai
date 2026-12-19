CREATE TABLE assets (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'default',
    name VARCHAR(128) NOT NULL,
    network VARCHAR(64) NOT NULL,
    criticality VARCHAR(16) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    CONSTRAINT uk_assets_tenant_network UNIQUE (tenant_id, network)
);

CREATE INDEX idx_assets_tenant ON assets (tenant_id);

ALTER TABLE incidents ADD COLUMN agent_trace TEXT;
