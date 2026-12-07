CREATE TABLE app_users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL,
    password_hash VARCHAR(100) NOT NULL,
    role VARCHAR(16) NOT NULL,
    enabled BOOLEAN NOT NULL,
    failed_login_attempts INTEGER NOT NULL,
    locked_until TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uk_app_users_username UNIQUE (username)
);

CREATE INDEX idx_app_users_enabled_role ON app_users (enabled, role);

CREATE TABLE alerts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    alert_id VARCHAR(64) NOT NULL,
    event_id VARCHAR(64) NOT NULL,
    alert_timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    src_ip VARCHAR(45) NOT NULL,
    dst_ip VARCHAR(45) NOT NULL,
    attack_type VARCHAR(64) NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    occurrence_count INTEGER DEFAULT 1 NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE,
    model_version VARCHAR(64),
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uk_alerts_alert_id UNIQUE (alert_id)
);

CREATE INDEX idx_alerts_status ON alerts (status);
CREATE INDEX idx_alerts_severity ON alerts (severity);
CREATE INDEX idx_alerts_created_at ON alerts (created_at);
CREATE INDEX idx_alerts_attack_type ON alerts (attack_type);

CREATE TABLE incidents (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    summary TEXT,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    src_ip VARCHAR(45),
    alert_count INTEGER DEFAULT 0 NOT NULL,
    first_seen TIMESTAMP WITH TIME ZONE,
    last_seen TIMESTAMP WITH TIME ZONE,
    analysis TEXT,
    mitre_technique VARCHAR(32),
    tactic VARCHAR(64),
    analysis_confidence DOUBLE PRECISION,
    analysis_pending BOOLEAN NOT NULL,
    severity_justification VARCHAR(500),
    analysis_evidence TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_incidents_status ON incidents (status);
CREATE INDEX idx_incidents_severity ON incidents (severity);
CREATE INDEX idx_incidents_created_at ON incidents (created_at);
CREATE INDEX idx_incidents_src_status_last_seen
    ON incidents (src_ip, status, last_seen);

CREATE TABLE incident_alerts (
    incident_id BIGINT NOT NULL,
    alert_id BIGINT NOT NULL,
    PRIMARY KEY (incident_id, alert_id),
    CONSTRAINT fk_incident_alerts_incident
        FOREIGN KEY (incident_id) REFERENCES incidents (id),
    CONSTRAINT fk_incident_alerts_alert
        FOREIGN KEY (alert_id) REFERENCES alerts (id)
);

CREATE TABLE proposed_actions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    proposal_id VARCHAR(64),
    incident_id BIGINT,
    action_type VARCHAR(32) NOT NULL,
    target VARCHAR(255) NOT NULL,
    tier VARCHAR(64),
    blast_radius TEXT,
    reason TEXT,
    risk TEXT,
    alternatives TEXT,
    critic_verdict TEXT,
    status VARCHAR(16) NOT NULL,
    decision_comment TEXT,
    decided_by VARCHAR(128),
    decided_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_proposed_actions_incident
        FOREIGN KEY (incident_id) REFERENCES incidents (id),
    CONSTRAINT uk_proposed_actions_proposal_id UNIQUE (proposal_id)
);

CREATE INDEX idx_proposed_actions_status ON proposed_actions (status);
CREATE INDEX idx_proposed_actions_created_at ON proposed_actions (created_at);

CREATE TABLE audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    action_id BIGINT NOT NULL,
    proposal_id VARCHAR(64),
    incident_id BIGINT,
    event_type VARCHAR(32) NOT NULL,
    action_type VARCHAR(32) NOT NULL,
    target VARCHAR(255) NOT NULL,
    decision VARCHAR(16) NOT NULL,
    actor VARCHAR(128) NOT NULL,
    comment TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_audit_logs_action ON audit_logs (action_id);
CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at);

CREATE TABLE blocked_ips (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    action_id BIGINT NOT NULL,
    target VARCHAR(45) NOT NULL,
    mode VARCHAR(16) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uk_blocked_ips_action_id UNIQUE (action_id),
    CONSTRAINT fk_blocked_ips_action
        FOREIGN KEY (action_id) REFERENCES proposed_actions (id)
);

CREATE INDEX idx_blocked_ips_created_at ON blocked_ips (created_at);

CREATE TABLE reports (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    incident_id BIGINT NOT NULL,
    report_json CLOB NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uk_reports_incident_id UNIQUE (incident_id),
    CONSTRAINT fk_reports_incident
        FOREIGN KEY (incident_id) REFERENCES incidents (id)
);
