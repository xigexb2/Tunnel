//! 在持有数据库维护锁时访问备份索引，期间不重新打开业务连接池。

use super::{MaintenanceConnection, MaintenanceGuard, format, recovery};
use crate::Backend;
use anyhow::{Context, Result, ensure};

const NAMESPACE: &[u8] = b"backup";
const KEY: &[u8] = b"catalog";
const MAX_SIZE: usize = 16 * 1024 * 1024;

/// 仅在读写备份目录时校验完整结构，允许先用同版快照回滚中断的 MySQL 导入。
async fn require_ready(connection: &mut MaintenanceConnection) -> Result<()> {
    let backend = match connection {
        MaintenanceConnection::Sqlite(_) => Backend::Sqlite,
        MaintenanceConnection::Postgres(_) => Backend::Postgres,
        MaintenanceConnection::Mysql(_) => Backend::Mysql,
    };
    ensure!(
        format::inspect(connection, backend).await? == Some(true),
        "备份目录要求已完成初始化的当前数据库"
    );
    recovery::ensure_inactive(connection).await
}

impl MaintenanceGuard {
    /// 读取当前数据库备份索引。SQLite 只在本次调用内打开专用连接。
    pub async fn backup_catalog(&mut self) -> Result<Option<Vec<u8>>> {
        let mut sqlite = self.connect_sqlite().await?;
        let connection = self
            .connection
            .as_mut()
            .or(sqlite.as_mut())
            .context("缺少维护连接")?;
        require_ready(connection).await?;
        match connection {
            MaintenanceConnection::Sqlite(connection) => Ok(sqlx::query_scalar(
                "SELECT state_value FROM runtime_state WHERE namespace=? AND state_key=?",
            )
            .bind(NAMESPACE)
            .bind(KEY)
            .fetch_optional(connection)
            .await?),
            MaintenanceConnection::Postgres(connection) => Ok(sqlx::query_scalar(
                "SELECT state_value FROM runtime_state WHERE namespace=$1 AND state_key=$2",
            )
            .bind(NAMESPACE)
            .bind(KEY)
            .fetch_optional(connection)
            .await?),
            MaintenanceConnection::Mysql(connection) => Ok(sqlx::query_scalar(
                "SELECT state_value FROM runtime_state WHERE namespace=? AND state_key=?",
            )
            .bind(NAMESPACE)
            .bind(KEY)
            .fetch_optional(connection)
            .await?),
        }
    }

    /// 在验证数据库当前格式后，原子提交完整备份索引。
    pub async fn set_backup_catalog(&mut self, value: &[u8]) -> Result<()> {
        ensure!(value.len() <= MAX_SIZE, "备份索引超出单值上限");
        let mut sqlite = self.connect_sqlite().await?;
        let connection = self
            .connection
            .as_mut()
            .or(sqlite.as_mut())
            .context("缺少维护连接")?;
        require_ready(connection).await?;
        macro_rules! write_catalog {
            ($connection:expr, $values:literal) => {
                sqlx::query(concat!(
                    "INSERT INTO runtime_state(namespace,state_key,state_value) ",
                    $values
                ))
                .bind(NAMESPACE)
                .bind(KEY)
                .bind(value)
                .execute($connection)
                .await?
            };
        }
        match connection {
            MaintenanceConnection::Sqlite(connection) => {
                write_catalog!(
                    connection,
                    "VALUES(?,?,?) ON CONFLICT(namespace,state_key) DO UPDATE SET state_value=excluded.state_value"
                );
            }
            MaintenanceConnection::Postgres(connection) => {
                write_catalog!(
                    connection,
                    "VALUES($1,$2,$3) ON CONFLICT(namespace,state_key) DO UPDATE SET state_value=excluded.state_value"
                );
            }
            MaintenanceConnection::Mysql(connection) => {
                write_catalog!(
                    connection,
                    "VALUES(?,?,?) ON DUPLICATE KEY UPDATE state_value=VALUES(state_value)"
                );
            }
        }
        Ok(())
    }

    pub(super) async fn connect_sqlite(&self) -> Result<Option<MaintenanceConnection>> {
        match self.sqlite_url.as_deref() {
            Some(url) => Ok(Some(
                MaintenanceConnection::connect(url, Backend::Sqlite).await?,
            )),
            None => Ok(None),
        }
    }
}
