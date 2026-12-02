//! 让迁移与运行连接复用版本、迁移和会话锁校验。

mod native;
pub(super) use native::{
    Bind, MigrationConnection, MigrationRow, MigrationSession, configure_migration,
};

use super::{ledger::LEDGER_ROWS, maintenance::recovery::BLOCKING_SLOT_SQL, transfer::ownership};
use anyhow::{Context, Result};
use sqlx::{MySqlConnection, PgConnection, Row, SqliteConnection};
use std::future::Future;

pub(super) type LedgerRow = (i64, String, i64, i64);

/// 仅声明运行围栏所需的查询，原生连接使用自身驱动的类型和事务。
pub(crate) trait RuntimeConnection: Send {
    fn statement(&mut self, sql: &str) -> impl Future<Output = sqlx::Result<()>> + Send;

    fn flag(
        &mut self,
        sql: &str,
        argument: Option<i64>,
    ) -> impl Future<Output = sqlx::Result<bool>> + Send;

    fn active_lease(
        &mut self,
        sql: &str,
        instance: &str,
        generation: i64,
    ) -> impl Future<Output = sqlx::Result<bool>> + Send;

    fn ledger_rows(&mut self) -> impl Future<Output = Result<Vec<LedgerRow>>> + Send;

    fn verify_cutover(&mut self) -> impl Future<Output = Result<()>> + Send;

    fn verify_recovery_idle(&mut self) -> impl Future<Output = Result<()>> + Send;
}

macro_rules! statement_and_flags {
    () => {
        async fn statement(&mut self, sql: &str) -> sqlx::Result<()> {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(self)
                .await
                .map(|_| ())
        }

        async fn flag(&mut self, sql: &str, argument: Option<i64>) -> sqlx::Result<bool> {
            let mut query = sqlx::query_scalar::<_, Option<i64>>(sqlx::AssertSqlSafe(sql));
            if let Some(argument) = argument {
                query = query.bind(argument);
            }
            Ok(query.fetch_one(self).await? == Some(1))
        }

        async fn active_lease(
            &mut self,
            sql: &str,
            instance: &str,
            generation: i64,
        ) -> sqlx::Result<bool> {
            Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
                .bind(instance)
                .bind(generation)
                .fetch_optional(self)
                .await?
                .is_some())
        }

        async fn verify_recovery_idle(&mut self) -> Result<()> {
            let blocked = sqlx::query_scalar::<_, i64>(BLOCKING_SLOT_SQL)
                .fetch_optional(self)
                .await?;
            anyhow::ensure!(
                blocked.is_none(),
                "数据库已进入受控恢复，请使用 secure-recovery status 检查状态"
            );
            Ok(())
        }
    };
}

impl RuntimeConnection for PgConnection {
    statement_and_flags!();

    async fn ledger_rows(&mut self) -> Result<Vec<LedgerRow>> {
        sqlx::query_as(LEDGER_ROWS)
            .fetch_all(self)
            .await
            .context("读取数据库版本台账失败")
    }

    async fn verify_cutover(&mut self) -> Result<()> {
        let row: Option<ownership::StateRow> = sqlx::query_as(ownership::SELECT)
            .fetch_optional(self)
            .await?;
        ownership::verify_startable(row.map(ownership::decode_state).transpose()?)
    }
}

impl RuntimeConnection for SqliteConnection {
    statement_and_flags!();

    async fn ledger_rows(&mut self) -> Result<Vec<LedgerRow>> {
        sqlx::query_as(LEDGER_ROWS)
            .fetch_all(self)
            .await
            .context("读取数据库版本台账失败")
    }

    async fn verify_cutover(&mut self) -> Result<()> {
        let row: Option<ownership::StateRow> = sqlx::query_as(ownership::SELECT)
            .fetch_optional(self)
            .await?;
        ownership::verify_startable(row.map(ownership::decode_state).transpose()?)
    }
}

impl RuntimeConnection for MySqlConnection {
    statement_and_flags!();

    async fn ledger_rows(&mut self) -> Result<Vec<LedgerRow>> {
        sqlx::query(LEDGER_ROWS)
            .fetch_all(self)
            .await
            .context("读取数据库版本台账失败")?
            .into_iter()
            .map(|record| {
                Ok((
                    record.try_get(0)?,
                    record.try_get_unchecked(1)?,
                    record.try_get(2)?,
                    record.try_get(3)?,
                ))
            })
            .collect()
    }

    async fn verify_cutover(&mut self) -> Result<()> {
        let record = sqlx::query(ownership::SELECT).fetch_optional(self).await?;
        let Some(record) = record else {
            return Ok(());
        };
        // utf8mb4_bin 的文本列带 BINARY 标记，照常执行 UTF-8 解码。
        let state = ownership::decode_state((
            record.try_get_unchecked(0)?,
            record.try_get_unchecked(1)?,
            record.try_get_unchecked(2)?,
            record.try_get_unchecked(3)?,
            record.try_get_unchecked(4)?,
            record.try_get(5)?,
        ))?;
        ownership::verify_startable(Some(state))
    }
}
