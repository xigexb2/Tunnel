//! 保留 V12 已发布迁移及原有映射所有权记录，运行配置由平台统一管理。

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS account_route_ownership (
    owner VARCHAR(40) NOT NULL,
    path VARCHAR(128) NOT NULL,
    provider VARCHAR(36) NOT NULL,
    allowed_targets TEXT NOT NULL,
    receipt VARCHAR(64) NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE,
    FOREIGN KEY(provider) REFERENCES clients(id)
);
"#;
