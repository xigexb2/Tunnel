//! 持停机维护锁为当前数据库格式建立恢复围栏。

use super::super::{Endpoint, open};
use super::{Phase, RecoveryState, audit, read_state, required_state, sql};
use crate::{
    Backend,
    database::connection::{Bind, MaintenanceConnection, MaintenanceSession, RuntimeConnection},
};
use anyhow::{Result, ensure};
use tunnel_pki as pki;
use uuid::Uuid;

/// 在发布已恢复的数据库前写入新围栏，不沿用原环境的恢复阶段。
pub(in crate::database::maintenance) async fn seal_cold_import(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
) -> Result<RecoveryState> {
    let state = RecoveryState {
        recovery_id: Uuid::new_v4(),
        phase: Phase::Sealed,
        isolated_at: 0,
        updated_at: pki::now(),
    };
    session
        .statement("DELETE FROM secure_recovery WHERE slot=1")
        .await?;
    session.execute(
        &sql(backend, "INSERT INTO secure_recovery(slot,recovery_id,phase,isolated_at,updated_at) VALUES(1,?,'sealed',0,?)"),
        &[state.recovery_id.to_string().as_str().into(), state.updated_at.into()],
    ).await?;
    audit(
        session,
        backend,
        state.recovery_id,
        "cold_restore_sealed",
        "",
    )
    .await?;
    Ok(state)
}

/// 等待普通网关与平台 SSH 释放连接，获取维护排他权后隔离数据库。
pub async fn enter(endpoint: Endpoint<'_>) -> Result<RecoveryState> {
    let backend = endpoint.backend;
    let (report, mut locked) = open(endpoint, true).await?;
    ensure!(
        report.schema_ready == Some(true),
        "安全恢复要求已初始化的当前数据库格式"
    );
    let connection = &mut locked.connection;
    seal_existing(connection, backend).await?;
    let sealed = required_state(connection).await?;
    if sealed.phase != Phase::Sealed {
        return Ok(sealed);
    }
    let now = pki::now();
    let mut tx = connection.begin(false).await?;
    let session = &mut tx.session();
    session.execute(&sql(
        backend,
        "UPDATE secure_recovery SET phase='isolated',isolated_at=?,updated_at=? WHERE slot=1",
    ), &[now.into(), now.into()])
    .await?;
    // 隔离状态与废止旧设备 key 在同一事务内提交。
    session
        .statement("DELETE FROM client_certificate_bundles")
        .await?;
    session.statement("DELETE FROM client_keys").await?;
    // 一并撤销备份中的 FRP 实例身份，保留证书历史供重放检查。
    session
        .execute(
            &sql(
                backend,
                "DELETE FROM runtime_state WHERE namespace IN (?,?)",
            ),
            &[
                Bind::Binary(b"frp_client_head"),
                Bind::Binary(b"frp_client_material"),
            ],
        )
        .await?;
    audit(session, backend, sealed.recovery_id, "recovery_entered", "").await?;
    tx.commit().await?;
    required_state(connection).await
}

async fn seal_existing(connection: &mut MaintenanceConnection, backend: Backend) -> Result<()> {
    let current = read_state(connection).await?;
    if current.is_some_and(|state| state.phase != Phase::Completed) {
        return Ok(());
    }
    let mut tx = connection.begin(false).await?;
    let session = &mut tx.session();
    session
        .statement("DELETE FROM secure_recovery WHERE slot=1")
        .await?;
    session.execute(&sql(backend, "INSERT INTO secure_recovery(slot,recovery_id,phase,isolated_at,updated_at) VALUES(1,?,'sealed',0,?)"),
        &[Uuid::new_v4().to_string().as_str().into(), pki::now().into()])
        .await?;
    tx.commit().await?;
    Ok(())
}
