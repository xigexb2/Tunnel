//! 升级、恢复与数据库迁移在原生 SQLx 会话中共享锁和事务。

use super::{LedgerRow, RuntimeConnection};
use crate::{Backend, upgrade::VERIFY_SQLITE_SESSION};
use anyhow::{Context, Result, ensure};
use sqlx::{
    Connection, MySql, MySqlConnection, PgConnection, Postgres, Sqlite, SqliteConnection,
    Transaction,
};
use std::time::Duration;

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(8);

pub(in crate::upgrade) enum MigrationConnection {
    Sqlite(SqliteConnection),
    Postgres(PgConnection),
    Mysql(MySqlConnection),
}

pub(in crate::upgrade) enum MigrationSession<'a> {
    Sqlite(&'a mut SqliteConnection),
    Postgres(&'a mut PgConnection),
    Mysql(&'a mut MySqlConnection),
}

pub(in crate::upgrade) enum MigrationTransaction<'a> {
    Sqlite(Transaction<'a, Sqlite>),
    Postgres(Transaction<'a, Postgres>),
    Mysql(Transaction<'a, MySql>),
}

macro_rules! dispatch {
    ($kind:ident, $value:expr, $connection:ident => $operation:expr) => {
        match $value {
            $kind::Sqlite($connection) => $operation,
            $kind::Postgres($connection) => $operation,
            $kind::Mysql($connection) => $operation,
        }
    };
}

mod query;
pub(in crate::upgrade) use query::{Bind, MigrationRow};

impl MigrationConnection {
    pub(in crate::upgrade) async fn connect(url: &str, backend: Backend) -> Result<Self> {
        let mut connection = tokio::time::timeout(CONNECTION_TIMEOUT, async {
            let connection = match backend {
                Backend::Sqlite => {
                    let options = url
                        .parse::<sqlx::sqlite::SqliteConnectOptions>()
                        .context("数据库连接参数无效")?
                        .busy_timeout(Duration::from_secs(5))
                        .synchronous(sqlx::sqlite::SqliteSynchronous::Full)
                        .foreign_keys(true);
                    Self::Sqlite(SqliteConnection::connect_with(&options).await?)
                }
                Backend::Postgres => {
                    let options = url.parse().context("数据库连接参数无效")?;
                    Self::Postgres(PgConnection::connect_with(&options).await?)
                }
                Backend::Mysql => {
                    let options = url.parse().context("数据库连接参数无效")?;
                    Self::Mysql(MySqlConnection::connect_with(&options).await?)
                }
            };
            Ok::<_, anyhow::Error>(connection)
        })
        .await
        .context("连接数据库超时")?
        .context("连接数据库失败")?;
        if let Self::Sqlite(connection) = &mut connection {
            ensure!(
                connection.flag(VERIFY_SQLITE_SESSION, None).await?,
                "SQLite 连接参数校验失败"
            );
        }
        Ok(connection)
    }

    pub(in crate::upgrade) fn session(&mut self) -> MigrationSession<'_> {
        match self {
            Self::Sqlite(connection) => MigrationSession::Sqlite(connection),
            Self::Postgres(connection) => MigrationSession::Postgres(connection),
            Self::Mysql(connection) => MigrationSession::Mysql(connection),
        }
    }

    pub(in crate::upgrade) async fn begin(
        &mut self,
        sqlite_immediate: bool,
    ) -> Result<MigrationTransaction<'_>, sqlx::Error> {
        Ok(match self {
            Self::Sqlite(connection) => {
                let transaction = if sqlite_immediate {
                    connection.begin_with("BEGIN IMMEDIATE").await?
                } else {
                    connection.begin().await?
                };
                MigrationTransaction::Sqlite(transaction)
            }
            Self::Postgres(connection) => MigrationTransaction::Postgres(connection.begin().await?),
            Self::Mysql(connection) => MigrationTransaction::Mysql(connection.begin().await?),
        })
    }

    pub(in crate::upgrade) async fn close(self) -> Result<(), sqlx::Error> {
        dispatch!(Self, self, connection => connection.close().await)
    }

    pub(in crate::upgrade) async fn sqlite_journal_mode(
        &mut self,
        enable_wal: bool,
    ) -> Result<String> {
        let Self::Sqlite(connection) = self else {
            anyhow::bail!("SQLite 日志模式检查要求 SQLite 会话");
        };
        let statement = if enable_wal {
            "PRAGMA journal_mode=WAL"
        } else {
            "PRAGMA journal_mode"
        };
        sqlx::query_scalar(statement)
            .fetch_one(connection)
            .await
            .context("读取 SQLite 日志模式失败")
    }
}

impl MigrationTransaction<'_> {
    pub(in crate::upgrade) fn session(&mut self) -> MigrationSession<'_> {
        match self {
            Self::Sqlite(transaction) => MigrationSession::Sqlite(transaction),
            Self::Postgres(transaction) => MigrationSession::Postgres(transaction),
            Self::Mysql(transaction) => MigrationSession::Mysql(transaction),
        }
    }

    pub(in crate::upgrade) async fn commit(self) -> Result<(), sqlx::Error> {
        dispatch!(Self, self, transaction => transaction.commit().await)
    }

    pub(in crate::upgrade) async fn rollback(self) -> Result<(), sqlx::Error> {
        dispatch!(Self, self, transaction => transaction.rollback().await)
    }
}

impl RuntimeConnection for MigrationSession<'_> {
    async fn statement(&mut self, sql: &str) -> sqlx::Result<()> {
        dispatch!(Self, self, connection => connection.statement(sql).await)
    }

    async fn flag(&mut self, sql: &str, argument: Option<i64>) -> sqlx::Result<bool> {
        dispatch!(Self, self, connection => connection.flag(sql, argument).await)
    }

    async fn active_lease(
        &mut self,
        sql: &str,
        instance: &str,
        generation: i64,
    ) -> sqlx::Result<bool> {
        dispatch!(Self, self, connection => connection.active_lease(sql, instance, generation).await)
    }

    async fn ledger_rows(&mut self) -> Result<Vec<LedgerRow>> {
        dispatch!(Self, self, connection => connection.ledger_rows().await)
    }

    async fn verify_cutover(&mut self) -> Result<()> {
        dispatch!(Self, self, connection => connection.verify_cutover().await)
    }

    async fn verify_recovery_idle(&mut self) -> Result<()> {
        dispatch!(Self, self, connection => connection.verify_recovery_idle().await)
    }
}

impl RuntimeConnection for MigrationConnection {
    async fn statement(&mut self, sql: &str) -> sqlx::Result<()> {
        self.session().statement(sql).await
    }

    async fn flag(&mut self, sql: &str, argument: Option<i64>) -> sqlx::Result<bool> {
        self.session().flag(sql, argument).await
    }

    async fn active_lease(
        &mut self,
        sql: &str,
        instance: &str,
        generation: i64,
    ) -> sqlx::Result<bool> {
        self.session().active_lease(sql, instance, generation).await
    }

    async fn ledger_rows(&mut self) -> Result<Vec<LedgerRow>> {
        self.session().ledger_rows().await
    }

    async fn verify_cutover(&mut self) -> Result<()> {
        self.session().verify_cutover().await
    }

    async fn verify_recovery_idle(&mut self) -> Result<()> {
        self.session().verify_recovery_idle().await
    }
}

pub(in crate::upgrade) async fn configure_migration(
    connection: &mut MigrationConnection,
    backend: Backend,
) -> Result<()> {
    let statement = match backend {
        Backend::Sqlite => return Ok(()),
        Backend::Postgres => "SET lock_timeout='5s'",
        Backend::Mysql => "SET SESSION lock_wait_timeout=5",
    };
    connection
        .statement(statement)
        .await
        .context("设置数据库结构锁超时失败")
}
