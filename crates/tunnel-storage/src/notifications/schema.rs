//! 新增表仅使用三库共有类型，运行时随存储初始化按依赖顺序创建

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS notification_gate (id BIGINT PRIMARY KEY, epoch BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS notification_channels (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, name VARCHAR(120) NOT NULL,
    kind VARCHAR(12) NOT NULL, sealed_config VARCHAR(12000) NOT NULL, enabled BIGINT NOT NULL,
    revision BIGINT NOT NULL, next_send_at BIGINT NOT NULL, next_test_at BIGINT NOT NULL,
    UNIQUE(owner,id), UNIQUE(owner,name), FOREIGN KEY(owner) REFERENCES accounts(username)
);
CREATE TABLE IF NOT EXISTS notification_rules (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, name VARCHAR(120) NOT NULL,
    event_type VARCHAR(40) NOT NULL, severity VARCHAR(12) NOT NULL, resource VARCHAR(128),
    enabled BIGINT NOT NULL, fire_after_secs BIGINT NOT NULL, recover_after_secs BIGINT NOT NULL,
    mute_until BIGINT NOT NULL, revision BIGINT NOT NULL, UNIQUE(owner,id), UNIQUE(owner,name),
    UNIQUE(event_type,id), FOREIGN KEY(owner) REFERENCES accounts(username)
);
CREATE TABLE IF NOT EXISTS notification_rule_channels (
    owner VARCHAR(40) NOT NULL, rule_id VARCHAR(36) NOT NULL, channel_id VARCHAR(36) NOT NULL,
    PRIMARY KEY(rule_id,channel_id), UNIQUE(owner,channel_id,rule_id),
    FOREIGN KEY(owner,rule_id) REFERENCES notification_rules(owner,id),
    FOREIGN KEY(owner,channel_id) REFERENCES notification_channels(owner,id)
);
CREATE TABLE IF NOT EXISTS notification_alerts (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, rule_id VARCHAR(36) NOT NULL,
    rule_revision BIGINT NOT NULL, resource VARCHAR(128) NOT NULL, event_type VARCHAR(40) NOT NULL,
    severity VARCHAR(12) NOT NULL, status VARCHAR(12) NOT NULL, revision BIGINT NOT NULL,
    last_observed_at BIGINT NOT NULL, changed_at BIGINT NOT NULL, recovery_since BIGINT,
    suppressed BIGINT NOT NULL, UNIQUE(rule_id,resource), UNIQUE(owner,changed_at,id)
);
CREATE TABLE IF NOT EXISTS notification_deliveries (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, channel_id VARCHAR(36) NOT NULL,
    channel_name VARCHAR(120) NOT NULL, channel_revision BIGINT NOT NULL,
    alert_id VARCHAR(36), alert_revision BIGINT, event_type VARCHAR(40) NOT NULL,
    severity VARCHAR(12) NOT NULL, status VARCHAR(20) NOT NULL, source VARCHAR(12) NOT NULL,
    attempts BIGINT NOT NULL, max_attempts BIGINT NOT NULL, created_at BIGINT NOT NULL,
    next_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, finished_at BIGINT, elapsed_ms BIGINT,
    result_code VARCHAR(64), parent_id VARCHAR(36), attempt_id VARCHAR(36), lease_until BIGINT,
    deduplication_key VARCHAR(128) NOT NULL UNIQUE,
    message TEXT NOT NULL, UNIQUE(owner,created_at,id), UNIQUE(status,next_at,id),
    UNIQUE(parent_id,created_at),
    UNIQUE(channel_id,owner,created_at,id)
);
CREATE TABLE IF NOT EXISTS notification_audit (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, action VARCHAR(24) NOT NULL,
    subject VARCHAR(36) NOT NULL, happened_at BIGINT NOT NULL, UNIQUE(owner,happened_at,id)
);
CREATE TABLE IF NOT EXISTS notification_smtp_progress (
    delivery_id VARCHAR(36) PRIMARY KEY, accepted BIGINT NOT NULL, refused BIGINT NOT NULL,
    FOREIGN KEY(delivery_id) REFERENCES notification_deliveries(id) ON DELETE CASCADE
);
"#;

pub(crate) const RULE_POLICY_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS notification_rule_policies (
    rule_id VARCHAR(36) PRIMARY KEY, config TEXT NOT NULL,
    FOREIGN KEY(rule_id) REFERENCES notification_rules(id) ON DELETE CASCADE
);
"#;
