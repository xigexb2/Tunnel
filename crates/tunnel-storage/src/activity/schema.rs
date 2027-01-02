//! 连接活动日志表和索引定义。

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS connection_activity (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL,
    mapping_path VARCHAR(128) NOT NULL, mapping_label VARCHAR(120) NOT NULL,
    mapping_kind VARCHAR(16) NOT NULL, transport VARCHAR(16) NOT NULL,
    public_route VARCHAR(160) NOT NULL, provider VARCHAR(36) NOT NULL,
    provider_label VARCHAR(120) NOT NULL, visitor VARCHAR(36) NOT NULL,
    visitor_label VARCHAR(120) NOT NULL, target VARCHAR(160) NOT NULL,
    source_ip VARCHAR(80) NOT NULL, source_port BIGINT NOT NULL,
    source_address VARCHAR(120) NOT NULL, ip_country VARCHAR(80) NOT NULL,
    ip_region VARCHAR(120) NOT NULL, ip_isp VARCHAR(160) NOT NULL,
    ip_asn VARCHAR(80) NOT NULL, security_group_id VARCHAR(36) NOT NULL,
    security_group_name VARCHAR(120) NOT NULL, security_action VARCHAR(16) NOT NULL,
    security_rule_index BIGINT NOT NULL, security_rule_cidr VARCHAR(80) NOT NULL,
    security_rule_action VARCHAR(16) NOT NULL, security_protocol VARCHAR(16) NOT NULL,
    security_port_start BIGINT NOT NULL, security_port_end BIGINT NOT NULL,
    started_at BIGINT NOT NULL, established_at BIGINT, disconnected_at BIGINT,
    duration_ms BIGINT NOT NULL, bytes_up BIGINT NOT NULL, bytes_down BIGINT NOT NULL,
    datagrams_up BIGINT NOT NULL, datagrams_down BIGINT NOT NULL,
    status VARCHAR(16) NOT NULL, close_reason VARCHAR(160) NOT NULL,
    endpoint_id VARCHAR(36) NOT NULL DEFAULT '', endpoint_label VARCHAR(120) NOT NULL DEFAULT '',
    endpoint_path VARCHAR(255) NOT NULL DEFAULT '', route_mode VARCHAR(32) NOT NULL DEFAULT ''
);
"#;

pub(crate) const INDEXES: &str = "
CREATE INDEX connection_activity_time ON connection_activity(started_at,id);
CREATE INDEX connection_activity_source_time ON connection_activity(source_ip,started_at,id);
CREATE INDEX connection_activity_security_time ON connection_activity(security_group_id,started_at,id);
CREATE INDEX connection_activity_mapping_time ON connection_activity(owner,mapping_path,started_at,id);
CREATE INDEX connection_activity_endpoint_time ON connection_activity(endpoint_id,started_at,id);
CREATE INDEX connection_activity_route_mode_time ON connection_activity(route_mode,started_at,id);
";
