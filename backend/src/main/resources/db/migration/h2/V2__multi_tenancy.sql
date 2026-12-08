-- Phase 1: multi-tenancy. Every tenant-owned table gains a non-null,
-- indexed tenant_id referencing organizations.slug. Existing rows are
-- backfilled to the seeded "default" organization.

CREATE TABLE organizations (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    slug VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uk_organizations_slug UNIQUE (slug)
);

INSERT INTO organizations (slug, name, created_at)
VALUES ('default', 'Default Organization', CURRENT_TIMESTAMP);

ALTER TABLE app_users ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'default';
ALTER TABLE alerts ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'default';
ALTER TABLE incidents ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'default';
ALTER TABLE proposed_actions ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'default';
ALTER TABLE audit_logs ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'default';
ALTER TABLE blocked_ips ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'default';
ALTER TABLE reports ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'default';

CREATE INDEX idx_app_users_tenant ON app_users (tenant_id);
CREATE INDEX idx_alerts_tenant ON alerts (tenant_id);
CREATE INDEX idx_incidents_tenant ON incidents (tenant_id);
CREATE INDEX idx_proposed_actions_tenant ON proposed_actions (tenant_id);
CREATE INDEX idx_audit_logs_tenant ON audit_logs (tenant_id);
CREATE INDEX idx_blocked_ips_tenant ON blocked_ips (tenant_id);
CREATE INDEX idx_reports_tenant ON reports (tenant_id);

-- Natural keys become tenant-scoped.
ALTER TABLE alerts DROP CONSTRAINT uk_alerts_alert_id;
ALTER TABLE alerts ADD CONSTRAINT uk_alerts_tenant_alert_id UNIQUE (tenant_id, alert_id);

ALTER TABLE proposed_actions DROP CONSTRAINT uk_proposed_actions_proposal_id;
ALTER TABLE proposed_actions ADD CONSTRAINT uk_proposed_actions_tenant_proposal_id
    UNIQUE (tenant_id, proposal_id);

-- Cross-resource read audit trail (incidents/reports access by user/service).
CREATE TABLE resource_access_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    actor VARCHAR(128) NOT NULL,
    resource_type VARCHAR(32) NOT NULL,
    resource_id VARCHAR(64) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_resource_access_tenant ON resource_access_logs (tenant_id);
CREATE INDEX idx_resource_access_created_at ON resource_access_logs (created_at);
CREATE INDEX idx_resource_access_resource ON resource_access_logs (resource_type, resource_id);
