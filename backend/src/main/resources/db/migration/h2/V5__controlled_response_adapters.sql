ALTER TABLE organizations ADD COLUMN response_adapter_mode VARCHAR(16) DEFAULT 'SIMULATED' NOT NULL;
ALTER TABLE organizations ADD COLUMN enabled_response_actions VARCHAR(255) DEFAULT 'BLOCK_IP' NOT NULL;
ALTER TABLE organizations ADD COLUMN real_response_enabled BOOLEAN DEFAULT FALSE NOT NULL;
ALTER TABLE organizations ADD COLUMN real_response_allowed_cidrs TEXT;
ALTER TABLE organizations ADD COLUMN response_block_ttl_seconds INTEGER DEFAULT 3600 NOT NULL;

ALTER TABLE proposed_actions ADD COLUMN adapter_mode VARCHAR(16);
ALTER TABLE proposed_actions ADD COLUMN before_state TEXT;
ALTER TABLE proposed_actions ADD COLUMN after_state TEXT;
ALTER TABLE proposed_actions ADD COLUMN rollback_payload TEXT;
ALTER TABLE proposed_actions ADD COLUMN rollback_path TEXT;
ALTER TABLE proposed_actions ADD COLUMN expires_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE proposed_actions ADD COLUMN execution_status VARCHAR(32);

ALTER TABLE audit_logs ADD COLUMN adapter_mode VARCHAR(16);
ALTER TABLE audit_logs ADD COLUMN before_state TEXT;
ALTER TABLE audit_logs ADD COLUMN after_state TEXT;
ALTER TABLE audit_logs ADD COLUMN rollback_payload TEXT;
ALTER TABLE audit_logs ADD COLUMN rollback_path TEXT;
ALTER TABLE audit_logs ADD COLUMN expires_at TIMESTAMP WITH TIME ZONE;

ALTER TABLE blocked_ips ADD COLUMN adapter_mode VARCHAR(16) DEFAULT 'SIMULATED' NOT NULL;
ALTER TABLE blocked_ips ADD COLUMN before_state TEXT;
ALTER TABLE blocked_ips ADD COLUMN after_state TEXT;
ALTER TABLE blocked_ips ADD COLUMN rollback_payload TEXT;
ALTER TABLE blocked_ips ADD COLUMN expires_at TIMESTAMP WITH TIME ZONE;
