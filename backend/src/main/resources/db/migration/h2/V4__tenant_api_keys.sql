-- Phase 3: per-tenant ingestion API keys. Keys are looked up by SHA-256
-- hash before any tenant context exists, so (like app_users) this table is
-- deliberately NOT Hibernate-@TenantId filtered; tenant_id is a plain
-- indexed column enforced by the service layer.

CREATE TABLE tenant_api_keys (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    key_prefix VARCHAR(16) NOT NULL,
    key_hash VARCHAR(64) NOT NULL,
    rate_limit_rpm INT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_used_at TIMESTAMP WITH TIME ZONE,
    revoked_at TIMESTAMP WITH TIME ZONE,
    CONSTRAINT uk_tenant_api_keys_hash UNIQUE (key_hash)
);

CREATE INDEX idx_tenant_api_keys_tenant ON tenant_api_keys (tenant_id);
