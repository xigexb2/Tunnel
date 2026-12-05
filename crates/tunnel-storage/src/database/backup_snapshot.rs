//! 检查数据库是否满足网关在线导出的一致性条件。

use crate::{Database, repository::NativePool};
use anyhow::{Context, Result, ensure};

const MYSQL_INNODB_ONLY: &str = "
    SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'
      AND (ENGINE IS NULL OR ENGINE <> 'InnoDB')";

impl Database {
    /// SQLite 须保持 WAL，MySQL 的专用库须由 InnoDB 表组成。
    /// PostgreSQL 的导出工具会自行取得全库事务快照。
    pub async fn ensure_online_backup(&self) -> Result<()> {
        match self.repository.read() {
            NativePool::Sqlite(pool) => {
                let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
                    .fetch_one(pool)
                    .await
                    .context("读取 SQLite 日志模式")?;
                ensure!(mode == "wal", "SQLite 在线备份要求 WAL 日志模式");
            }
            NativePool::Mysql(pool) => {
                let count: i64 = sqlx::query_scalar(MYSQL_INNODB_ONLY)
                    .fetch_one(pool)
                    .await
                    .context("检查 MySQL 在线快照的存储引擎")?;
                ensure!(count == 0, "MySQL 在线备份要求所有基础表使用 InnoDB");
            }
            NativePool::Postgres(_) => {}
        }
        Ok(())
    }
}
