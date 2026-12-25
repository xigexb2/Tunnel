//! 定义账号、客户端身份与映射的基础表，使用三个数据库共有的类型和约束

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS accounts (username VARCHAR(40) PRIMARY KEY, role VARCHAR(16) NOT NULL, password TEXT NOT NULL, must_change BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS clients (id VARCHAR(36) PRIMARY KEY, label TEXT NOT NULL, note VARCHAR(360) NOT NULL DEFAULT '', apply_global_security_group BIGINT NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS client_keys (client_id VARCHAR(36) PRIMARY KEY, digest VARCHAR(64) NOT NULL UNIQUE, sealed_key VARCHAR(96) NOT NULL, FOREIGN KEY(client_id) REFERENCES clients(id));
CREATE TABLE IF NOT EXISTS certificates (fingerprint VARCHAR(64) PRIMARY KEY, device VARCHAR(36) NOT NULL, public_key_digest VARCHAR(64) NOT NULL, chain TEXT NOT NULL, expires BIGINT NOT NULL, UNIQUE(device, public_key_digest), FOREIGN KEY(device) REFERENCES clients(id));
CREATE TABLE IF NOT EXISTS client_owners (client_id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, FOREIGN KEY(client_id) REFERENCES clients(id), FOREIGN KEY(owner) REFERENCES accounts(username));
CREATE TABLE IF NOT EXISTS account_routes (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label TEXT NOT NULL, note VARCHAR(360) NOT NULL DEFAULT '', kind VARCHAR(8) NOT NULL, provider VARCHAR(36) NOT NULL, target TEXT NOT NULL, enabled BIGINT NOT NULL DEFAULT 1, apply_global_security_group BIGINT NOT NULL DEFAULT 1, apply_client_security_group BIGINT NOT NULL DEFAULT 1, PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES clients(id));
CREATE TABLE IF NOT EXISTS native_routes (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label VARCHAR(120) NOT NULL, note VARCHAR(360) NOT NULL DEFAULT '',
    kind VARCHAR(8) NOT NULL, provider VARCHAR(36), target TEXT NOT NULL,
    enabled BIGINT NOT NULL, apply_global_security_group BIGINT NOT NULL DEFAULT 1, apply_client_security_group BIGINT NOT NULL DEFAULT 1, port BIGINT NOT NULL CHECK(port BETWEEN 1 AND 65535),
    udp_responses BIGINT NOT NULL DEFAULT -1 CHECK(udp_responses BETWEEN -1 AND 1024),
    udp_timeout_ms BIGINT NOT NULL DEFAULT -1 CHECK(udp_timeout_ms BETWEEN -1 AND 60000),
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES clients(id)
);
CREATE TABLE IF NOT EXISTS native_route_proxy_protocol (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    version BIGINT NOT NULL CHECK(version IN (1,2)),
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
"#;
