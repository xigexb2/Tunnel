//! 迁移台账已记录待执行步骤，已明确回滚的锁冲突允许有限重试。

use super::{native_ports, run_step};
use crate::Backend;
use anyhow::{Context, Result};
use sqlx::{AnyConnection, Connection};
use std::time::Duration;

const MAX_ATTEMPTS: u32 = 3;

pub(super) async fn run(
    connection: &mut AnyConnection,
    backend: Backend,
    number: i64,
    step: &[&str],
) -> Result<()> {
    let mut attempt = 1;
    loop {
        match execute(connection, backend, number, step).await {
            Err(error) if attempt < MAX_ATTEMPTS && is_lock_conflict(backend, &error) => {
                tracing::warn!(step = number, attempt, "数据库升级遇到锁争用，重试当前步骤");
                let jitter = u64::from(uuid::Uuid::new_v4().as_bytes()[0] % 50);
                tokio::time::sleep(Duration::from_millis(u64::from(attempt) * 100 + jitter)).await;
                attempt += 1;
            }
            result => return result.with_context(|| format!("数据库升级步骤 {number} 失败")),
        }
    }
}

async fn execute(
    connection: &mut AnyConnection,
    backend: Backend,
    number: i64,
    step: &[&str],
) -> Result<()> {
    if matches!(backend, Backend::Mysql) {
        // MySQL DDL 可能隐式提交，重试时仍逐表核对真实结构。
        return run_step(connection, backend, number, step).await;
    }
    if matches!(backend, Backend::Sqlite) && number == native_ports::SQL_VERSION {
        native_ports::sqlite_foreign_keys(connection, false).await?;
        let result = transactional(connection, backend, number, step).await;
        native_ports::sqlite_foreign_keys(connection, true).await?;
        return result;
    }
    transactional(connection, backend, number, step).await
}

async fn transactional(
    connection: &mut AnyConnection,
    backend: Backend,
    number: i64,
    step: &[&str],
) -> Result<()> {
    let mut transaction = if matches!(backend, Backend::Sqlite) {
        connection.begin_with("BEGIN IMMEDIATE").await?
    } else {
        connection.begin().await?
    };
    if let Err(error) = run_step(&mut transaction, backend, number, step).await {
        if let Err(rollback) = transaction.rollback().await {
            // 回滚失败时当前连接状态未知，不允许按业务错误分类重试。
            anyhow::bail!("回滚数据库升级步骤失败：{rollback}");
        }
        return Err(error);
    }
    transaction.commit().await.context("提交数据库升级步骤失败")
}

fn is_lock_conflict(backend: Backend, error: &anyhow::Error) -> bool {
    let Some(error) = error
        .downcast_ref::<sqlx::Error>()
        .and_then(sqlx::Error::as_database_error)
    else {
        return false;
    };
    match backend {
        Backend::Postgres => matches!(error.code().as_deref(), Some("40001" | "40P01" | "55P03")),
        Backend::Mysql => error
            .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
            .is_some_and(|error| matches!(error.number(), 1205 | 1213)),
        Backend::Sqlite => error
            .code()
            .and_then(|code| code.parse::<i32>().ok())
            .is_some_and(|code| code & 0xff == 5),
    }
}
