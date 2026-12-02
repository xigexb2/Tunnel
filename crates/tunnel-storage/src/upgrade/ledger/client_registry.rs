//! 将客户端注册关系原位重命名，保留标识、凭据和关联数据。

use crate::{
    Backend,
    upgrade::{
        catalog::Catalog,
        connection::{MigrationSession, RuntimeConnection},
    },
};
use anyhow::{Result, ensure};

pub(super) const VERSION: usize = 30;
pub(super) const CLIENTS: &str = "CREATE TABLE IF NOT EXISTS clients (id VARCHAR(36) PRIMARY KEY, label TEXT NOT NULL, role VARCHAR(16) NOT NULL, rotate BIGINT NOT NULL DEFAULT 0)";
pub(super) const KEYS: &str = "CREATE TABLE IF NOT EXISTS client_keys (client_id VARCHAR(36) PRIMARY KEY, digest VARCHAR(64) NOT NULL UNIQUE, sealed_key VARCHAR(96) NOT NULL, FOREIGN KEY(client_id) REFERENCES clients(id))";
pub(super) const OWNERS: &str = "CREATE TABLE IF NOT EXISTS client_owners (client_id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, FOREIGN KEY(client_id) REFERENCES clients(id), FOREIGN KEY(owner) REFERENCES accounts(username))";
pub(super) const DECLARATIONS: &[&str] = &[CLIENTS, KEYS, OWNERS];
const TABLES: &[(&str, &str, bool)] = &[
    ("devices", "clients", false),
    ("device_keys", "client_keys", true),
    ("device_owners", "client_owners", true),
];

pub(in crate::upgrade) fn canonical_table(name: &str) -> &str {
    TABLES
        .iter()
        .find(|(old, _, _)| *old == name)
        .map_or(name, |(_, new, _)| new)
}

pub(super) fn allow_partial(
    catalog: &Catalog,
    name: &str,
    applied: usize,
    pending: bool,
) -> Result<bool> {
    // MySQL 的每个 DDL 都可能提交，待完成状态按真实表名重新进入。
    let in_progress = pending && applied + 1 == VERSION;
    for &(old, new, _) in TABLES {
        if name == old {
            let renamed = catalog.contains(new);
            ensure!(
                !renamed || !catalog.contains(old),
                "客户端迁移发现重复表 {old} 和 {new}"
            );
            if applied >= VERSION {
                ensure!(!catalog.contains(old), "客户端迁移后仍存在旧表 {old}");
                return Ok(true);
            }
            return Ok(in_progress && renamed);
        }
        if name == new && in_progress {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn apply(connection: &mut MigrationSession<'_>, backend: Backend) -> Result<()> {
    for &(old, new, rename_column) in TABLES {
        let mut catalog = Catalog::read(connection, backend).await?;
        if catalog.contains(old) {
            ensure!(
                !catalog.contains(new),
                "客户端迁移发现重复表 {old} 和 {new}"
            );
            connection
                .statement(&format!("ALTER TABLE {old} RENAME TO {new}"))
                .await?;
            catalog = Catalog::read(connection, backend).await?;
        }
        ensure!(catalog.contains(new), "客户端迁移缺少注册表 {new}");
        if rename_column {
            let has_legacy_column = catalog.columns(new)?.any(|(name, _)| name == "device");
            if has_legacy_column {
                connection
                    .statement(&format!(
                        "ALTER TABLE {new} RENAME COLUMN device TO client_id"
                    ))
                    .await?;
            }
        }
    }
    Ok(())
}
