//! 管理连接和运行连接共用格式及会话锁校验。

mod native;
pub(super) use native::{MaintenanceConnection, MaintenanceSession, configure_maintenance};

use super::{format, maintenance::recovery::BLOCKING_SLOT_SQL};
use anyhow::Result;
use sqlx::{MySqlConnection, PgConnection, Row, SqliteConnection};
use std::future::Future;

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

    fn schema_format(&mut self) -> impl Future<Output = Result<Option<(String, i64)>>> + Send;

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

    async fn schema_format(&mut self) -> Result<Option<(String, i64)>> {
        Ok(sqlx::query_as(format::SELECT).fetch_optional(self).await?)
    }
}

impl RuntimeConnection for SqliteConnection {
    statement_and_flags!();

    async fn schema_format(&mut self) -> Result<Option<(String, i64)>> {
        Ok(sqlx::query_as(format::SELECT).fetch_optional(self).await?)
    }
}

impl RuntimeConnection for MySqlConnection {
    statement_and_flags!();

    async fn schema_format(&mut self) -> Result<Option<(String, i64)>> {
        sqlx::query(format::SELECT)
            .fetch_optional(self)
            .await?
            .map(|record| Ok((record.try_get_unchecked(0)?, record.try_get(1)?)))
            .transpose()
    }
}
