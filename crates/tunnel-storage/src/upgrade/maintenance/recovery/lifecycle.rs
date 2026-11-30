//! 先持久化恢复围栏，再执行后续数据库升级。

use super::super::{LockedConnection, configure_session, connect};
use super::{Phase, RecoveryState, SCHEMA, audit, read_state, required_state, sql};
use crate::upgrade::{catalog::Catalog, configure_migration, fence, ledger, transfer};
use crate::{Backend, transfer::Endpoint};
use anyhow::{Result, ensure};
use sqlx::{AnyConnection, Connection};
use tunnel_pki as pki;
use uuid::Uuid;

/// 获取与数据库迁移相同的排他权，所有普通网关与平台 SSH 释放连接后才可隔离。
pub async fn enter(endpoint: Endpoint<'_>) -> Result<RecoveryState> {
    let backend = endpoint.backend;
    let mut locked = open_existing(endpoint).await?;
    let connection = &mut locked.connection;
    let version = ledger::inspect(connection, backend).await?;
    if version.describe().0 >= transfer::SCHEMA_VERSION {
        transfer::ensure_startable(connection).await?;
    }
    configure_migration(connection, backend).await?;
    sqlx::query(&ledger::dialect_ddl(backend, SCHEMA))
        .execute(&mut *connection)
        .await?;
    seal_existing(connection, backend).await?;
    if !version.complete() {
        ledger::upgrade(connection, backend, version).await?;
    }
    transfer::ensure_startable(connection).await?;
    let sealed = required_state(connection).await?;
    if sealed.phase != Phase::Sealed {
        return Ok(sealed);
    }
    let now = pki::now();
    let mut tx = connection.begin().await?;
    sqlx::query(&sql(
        backend,
        "UPDATE secure_recovery SET phase='isolated',isolated_at=?,updated_at=? WHERE slot=1",
    ))
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    // 隔离状态与废止旧邀请在同一事务内提交。
    sqlx::query("DELETE FROM enrollment")
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, backend, sealed.recovery_id, "recovery_entered", "").await?;
    tx.commit().await?;
    required_state(connection).await
}

async fn seal_existing(connection: &mut AnyConnection, backend: Backend) -> Result<()> {
    let current = read_state(connection).await?;
    if current.is_some_and(|state| state.phase != Phase::Completed) {
        return Ok(());
    }
    let mut tx = connection.begin().await?;
    sqlx::query("DELETE FROM secure_recovery WHERE slot=1")
        .execute(&mut *tx)
        .await?;
    sqlx::query(&sql(backend, "INSERT INTO secure_recovery(slot,recovery_id,phase,isolated_at,updated_at) VALUES(1,?,'sealed',0,?)"))
        .bind(Uuid::new_v4().to_string())
        .bind(pki::now())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn open_existing(endpoint: Endpoint<'_>) -> Result<LockedConnection> {
    let backend = endpoint.backend;
    let sqlite = match (backend, endpoint.sqlite_dir) {
        (Backend::Sqlite, Some(dir)) => Some(fence::SqliteLocks::open(dir).await?),
        (Backend::Postgres | Backend::Mysql, None) => None,
        _ => anyhow::bail!("数据库类型与本地数据目录不匹配"),
    };
    sqlx::any::install_default_drivers();
    let mut connection = connect(endpoint.url).await?;
    configure_session(&mut connection, backend).await?;
    fence::lock_migration_gate(&mut connection, backend).await?;
    fence::lock_schema(&mut connection, backend, sqlite.as_ref()).await?;
    let catalog = Catalog::read(&mut connection, backend).await?;
    ensure!(
        catalog.contains("accounts") || catalog.contains("admin"),
        "恢复目标没有现有业务数据库"
    );
    Ok(LockedConnection {
        connection,
        _sqlite_locks: sqlite,
    })
}
