CREATE TABLE tenant_api_keys (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    key_prefix VARCHAR(16) NOT NULL,
    key_hash VARCHAR(64) NOT NULL,
    rate_limit_rpm INT,
    created_at DATETIME(6) NOT NULL,
    last_used_at DATETIME(6),
    revoked_at DATETIME(6),
    CONSTRAINT uk_tenant_api_keys_hash UNIQUE (key_hash)
);

CREATE INDEX idx_tenant_api_keys_tenant ON tenant_api_keys (tenant_id);
