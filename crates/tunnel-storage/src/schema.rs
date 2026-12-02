//! 建表 SQL 使用三个数据库共有的类型和约束。

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS admin (id BIGINT PRIMARY KEY CHECK(id=1), password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices (id VARCHAR(36) PRIMARY KEY, label TEXT NOT NULL, role VARCHAR(16) NOT NULL, rotate BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS device_keys (device VARCHAR(36) PRIMARY KEY, digest VARCHAR(64) NOT NULL UNIQUE, sealed_key VARCHAR(96) NOT NULL, FOREIGN KEY(device) REFERENCES devices(id));
CREATE TABLE IF NOT EXISTS certificates (fingerprint VARCHAR(64) PRIMARY KEY, device VARCHAR(36) NOT NULL, public_key_digest VARCHAR(64) NOT NULL, chain TEXT NOT NULL, expires BIGINT NOT NULL, UNIQUE(device, public_key_digest), FOREIGN KEY(device) REFERENCES devices(id));
CREATE TABLE IF NOT EXISTS mappings (path VARCHAR(128) PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL, provider VARCHAR(36) NOT NULL, visitor VARCHAR(36) NOT NULL, target TEXT NOT NULL, enabled BIGINT NOT NULL DEFAULT 1, FOREIGN KEY(provider) REFERENCES devices(id), FOREIGN KEY(visitor) REFERENCES devices(id));
CREATE TABLE IF NOT EXISTS accounts (username VARCHAR(40) PRIMARY KEY, role VARCHAR(16) NOT NULL, password TEXT NOT NULL, must_change BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS device_owners (device VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, FOREIGN KEY(device) REFERENCES devices(id), FOREIGN KEY(owner) REFERENCES accounts(username));
CREATE TABLE IF NOT EXISTS account_routes (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label TEXT NOT NULL, kind VARCHAR(8) NOT NULL, provider VARCHAR(36) NOT NULL, visitor VARCHAR(36) NOT NULL, target TEXT NOT NULL, enabled BIGINT NOT NULL DEFAULT 1, PRIMARY KEY(owner,path), UNIQUE(visitor,path), FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES devices(id), FOREIGN KEY(visitor) REFERENCES devices(id));
CREATE TABLE IF NOT EXISTS native_routes (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label VARCHAR(120) NOT NULL,
    kind VARCHAR(8) NOT NULL, provider VARCHAR(36) NOT NULL, target VARCHAR(80) NOT NULL,
    enabled BIGINT NOT NULL, port BIGINT NOT NULL CHECK(port BETWEEN 1 AND 65535),
    udp_responses BIGINT NOT NULL DEFAULT -1 CHECK(udp_responses BETWEEN -1 AND 1024),
    udp_timeout_ms BIGINT NOT NULL DEFAULT -1 CHECK(udp_timeout_ms BETWEEN -1 AND 60000),
    PRIMARY KEY(owner,path), UNIQUE(kind,port),
    FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES devices(id)
);
CREATE TABLE IF NOT EXISTS native_route_proxy_protocol (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    version BIGINT NOT NULL CHECK(version IN (1,2)),
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
"#;
