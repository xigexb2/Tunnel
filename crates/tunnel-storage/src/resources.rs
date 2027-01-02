//! 端口归属、占用和来源访问规则共用现有数据库。

pub(super) mod bandwidth;
mod endpoints;
mod ports;
mod security;
pub(super) mod source_rule;
pub use endpoints::{EndpointCreated, EndpointDeletion, EndpointInput, EndpointNode};
pub(crate) use ports::decode_endpoint_ids;
pub use ports::{
    PortAvailability, PortGroup, PortGroupDeletion, PortGroupInput, PortPoolEntry, PortScope,
};
pub use security::{
    AccessAction, AccessDecision, AccessPolicy, AccessPolicySet, BindingChange,
    GlobalSecurityPolicy, SecurityBindingSpec, SecurityChange, SecurityEndpointBinding,
    SecurityGroup, SecurityGroupImpact, SecurityGroupInput, SecurityProtocol, SecurityRule,
};

pub(super) const RESOURCE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS ingress_endpoint_nodes (
    id VARCHAR(36) PRIMARY KEY, name VARCHAR(120) NOT NULL UNIQUE, address VARCHAR(255) NOT NULL,
    enabled BIGINT NOT NULL, created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS ingress_port_groups (
    id VARCHAR(36) PRIMARY KEY, name VARCHAR(120) NOT NULL UNIQUE, enabled BIGINT NOT NULL,
    scope VARCHAR(12) NOT NULL, assignee VARCHAR(40) NOT NULL, endpoint_id VARCHAR(4096)
);
CREATE TABLE IF NOT EXISTS ingress_port_pool (
    port BIGINT PRIMARY KEY CHECK(port BETWEEN 1 AND 65535), group_id VARCHAR(36) NOT NULL,
    enabled BIGINT NOT NULL, FOREIGN KEY(group_id) REFERENCES ingress_port_groups(id)
);
CREATE TABLE IF NOT EXISTS ingress_port_policy (
    id BIGINT PRIMARY KEY CHECK(id=1), pool_required BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS ingress_security_groups (
    owner VARCHAR(40), id VARCHAR(36) NOT NULL, name VARCHAR(120) NOT NULL,
    description VARCHAR(360) NOT NULL, enabled BIGINT NOT NULL, global_enabled BIGINT NOT NULL DEFAULT 0,
    global_order BIGINT NOT NULL DEFAULT 10, global_forced BIGINT NOT NULL DEFAULT 0,
    default_action VARCHAR(5) NOT NULL,
    rules TEXT NOT NULL, PRIMARY KEY(id)
);
CREATE TABLE IF NOT EXISTS ingress_security_bindings (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, group_id VARCHAR(36) NOT NULL,
    bind_order BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY(owner,path,group_id), UNIQUE(owner,path,bind_order), FOREIGN KEY(group_id) REFERENCES ingress_security_groups(id)
);
CREATE TABLE IF NOT EXISTS ingress_security_client_bindings (
    owner VARCHAR(40) NOT NULL, client_id VARCHAR(36) NOT NULL, group_id VARCHAR(36) NOT NULL,
    bind_order BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY(owner,client_id,group_id), UNIQUE(owner,client_id,bind_order), FOREIGN KEY(client_id) REFERENCES clients(id),
    FOREIGN KEY(group_id) REFERENCES ingress_security_groups(id)
);
CREATE TABLE IF NOT EXISTS ingress_security_endpoint_bindings (
    owner VARCHAR(40) NOT NULL, endpoint_id VARCHAR(36) NOT NULL, group_id VARCHAR(36) NOT NULL,
    bind_order BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY(owner,endpoint_id,group_id), UNIQUE(owner,endpoint_id,bind_order),
    FOREIGN KEY(endpoint_id) REFERENCES ingress_endpoint_nodes(id),
    FOREIGN KEY(group_id) REFERENCES ingress_security_groups(id)
);
"#;
