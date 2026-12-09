ALTER TABLE organizations ADD COLUMN response_adapter_mode VARCHAR(16) NOT NULL DEFAULT 'SIMULATED';
ALTER TABLE organizations ADD COLUMN enabled_response_actions VARCHAR(255) NOT NULL DEFAULT 'BLOCK_IP';
ALTER TABLE organizations ADD COLUMN real_response_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE organizations ADD COLUMN real_response_allowed_cidrs TEXT NULL;
ALTER TABLE organizations ADD COLUMN response_block_ttl_seconds INTEGER NOT NULL DEFAULT 3600;

ALTER TABLE proposed_actions ADD COLUMN adapter_mode VARCHAR(16) NULL;
ALTER TABLE proposed_actions ADD COLUMN before_state TEXT NULL;
ALTER TABLE proposed_actions ADD COLUMN after_state TEXT NULL;
ALTER TABLE proposed_actions ADD COLUMN rollback_payload TEXT NULL;
ALTER TABLE proposed_actions ADD COLUMN rollback_path TEXT NULL;
ALTER TABLE proposed_actions ADD COLUMN expires_at TIMESTAMP NULL;
ALTER TABLE proposed_actions ADD COLUMN execution_status VARCHAR(32) NULL;

ALTER TABLE audit_logs ADD COLUMN adapter_mode VARCHAR(16) NULL;
ALTER TABLE audit_logs ADD COLUMN before_state TEXT NULL;
ALTER TABLE audit_logs ADD COLUMN after_state TEXT NULL;
ALTER TABLE audit_logs ADD COLUMN rollback_payload TEXT NULL;
ALTER TABLE audit_logs ADD COLUMN rollback_path TEXT NULL;
ALTER TABLE audit_logs ADD COLUMN expires_at TIMESTAMP NULL;

ALTER TABLE blocked_ips ADD COLUMN adapter_mode VARCHAR(16) NOT NULL DEFAULT 'SIMULATED';
ALTER TABLE blocked_ips ADD COLUMN before_state TEXT NULL;
ALTER TABLE blocked_ips ADD COLUMN after_state TEXT NULL;
ALTER TABLE blocked_ips ADD COLUMN rollback_payload TEXT NULL;
ALTER TABLE blocked_ips ADD COLUMN expires_at TIMESTAMP NULL;
