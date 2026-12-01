//! 旧备份只开放离线恢复命令，完整撤权后才允许业务启动。

mod lifecycle;
mod reset;

pub use lifecycle::enter;

use super::{LockedConnection, open};
use crate::{Backend, managed_bootstrap::BootstrapBinding, row, transfer::Endpoint};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::{Any, AnyConnection, Connection, Row, SqliteConnection, Transaction, ValueRef};
use std::future::Future;
use tunnel_pki as pki;
use uuid::Uuid;

pub(crate) const TABLE: &str = "secure_recovery";
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS secure_recovery (
    slot BIGINT PRIMARY KEY CHECK(slot=1), recovery_id VARCHAR(36) NOT NULL,
    phase VARCHAR(16) NOT NULL, isolated_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
)";
pub(crate) const BLOCKING_SLOT_SQL: &str =
    "SELECT slot FROM secure_recovery WHERE slot=1 AND phase<>'completed'";
const SELECT: &str =
    "SELECT recovery_id,phase,isolated_at,updated_at FROM secure_recovery WHERE slot=1";
const INVITATION_TTL: i64 = 600;

#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Sealed,
    Isolated,
    Reenrollment,
    Completed,
}

impl Phase {
    fn parse(value: &str) -> Result<Self> {
        Ok(match value {
            "sealed" => Self::Sealed,
            "isolated" => Self::Isolated,
            "reenrollment" => Self::Reenrollment,
            "completed" => Self::Completed,
            _ => anyhow::bail!("安全恢复记录阶段无效"),
        })
    }
}

#[derive(Serialize)]
pub struct RecoveryState {
    recovery_id: Uuid,
    phase: Phase,
    isolated_at: i64,
    updated_at: i64,
}

#[derive(Serialize)]
pub struct RecoveryDevice {
    id: String,
    label: String,
    role: String,
    owner: Option<String>,
    administratively_revoked: bool,
}

#[derive(Serialize)]
pub struct RecoveryDevices {
    items: Vec<RecoveryDevice>,
    next_cursor: Option<String>,
}

pub struct Invitation {
    pub token: String,
    pub expires_at: i64,
}

impl RecoveryState {
    fn require_id(&self, recovery_id: Uuid) -> Result<()> {
        ensure!(
            self.recovery_id == recovery_id,
            "恢复编号已变更，请重新查看状态"
        );
        Ok(())
    }
}

pub(crate) async fn ensure_inactive(connection: &mut AnyConnection) -> Result<()> {
    let blocked: Option<i64> = sqlx::query_scalar(BLOCKING_SLOT_SQL)
        .fetch_optional(connection)
        .await?;
    ensure!(
        blocked.is_none(),
        "数据库已进入受控恢复，请使用 secure-recovery status 检查状态"
    );
    Ok(())
}

pub(super) async fn seal_snapshot(connection: &mut SqliteConnection) -> Result<RecoveryState> {
    let state = RecoveryState {
        recovery_id: Uuid::new_v4(),
        phase: Phase::Sealed,
        isolated_at: 0,
        updated_at: pki::now(),
    };
    sqlx::query("INSERT OR REPLACE INTO secure_recovery(slot,recovery_id,phase,isolated_at,updated_at) VALUES(1,?,'sealed',0,?)")
        .bind(state.recovery_id.to_string())
        .bind(state.updated_at)
        .execute(connection)
        .await?;
    Ok(state)
}

pub(super) async fn read_state(connection: &mut AnyConnection) -> Result<Option<RecoveryState>> {
    let row = sqlx::query(SELECT).fetch_optional(connection).await?;
    row.map(|record| {
        let recovery_id = row::utf8(&record, "recovery_id")?;
        let phase = row::utf8(&record, "phase")?;
        Ok(RecoveryState {
            recovery_id: Uuid::parse_str(&recovery_id).context("恢复编号无效")?,
            phase: Phase::parse(&phase)?,
            isolated_at: record.try_get("isolated_at")?,
            updated_at: record.try_get("updated_at")?,
        })
    })
    .transpose()
}

pub async fn status(endpoint: Endpoint<'_>) -> Result<Option<RecoveryState>> {
    Ok(super::inspect(endpoint).await?.secure_recovery)
}

/// 持恢复排他权核对登记代次与调用方提供的托管材料。
pub async fn verify_managed<F>(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
    verify: impl FnOnce(BootstrapBinding) -> F,
) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    let (mut locked, _) = active(endpoint, recovery_id).await?;
    let record = sqlx::query(
        "SELECT installation_id,database_nonce,material_digest FROM managed_bootstrap WHERE id=1",
    )
    .fetch_optional(&mut locked.connection)
    .await?
    .context("恢复点没有托管部署登记")?;
    let installation_id = row::utf8(&record, "installation_id")?;
    ensure!(installation_id != "external", "恢复点采用外部部署材料");
    let binding = BootstrapBinding {
        installation_id,
        database_nonce: row::utf8(&record, "database_nonce")?,
        material_digest: if record.try_get_raw("material_digest")?.is_null() {
            None
        } else {
            Some(row::utf8(&record, "material_digest")?)
        },
    };
    verify(binding).await?;
    locked.connection.close().await?;
    Ok(())
}

pub async fn devices(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
    after: Option<Uuid>,
) -> Result<RecoveryDevices> {
    let backend = endpoint.backend;
    let (mut locked, _) = active(endpoint, recovery_id).await?;
    let rows = sqlx::query(&sql(
        backend,
        "SELECT d.id,d.label,d.role,o.owner,r.device AS revoked_device \
        FROM devices d LEFT JOIN device_owners o ON o.device=d.id \
        LEFT JOIN device_revocations r ON r.device=d.id WHERE d.id>? ORDER BY d.id LIMIT 101",
    ))
    .bind(after.map(|id| id.to_string()).unwrap_or_default())
    .fetch_all(&mut locked.connection)
    .await?;
    let items: Vec<RecoveryDevice> = rows
        .iter()
        .take(100)
        .map(|record| -> Result<_> {
            Ok(RecoveryDevice {
                id: record.try_get("id")?,
                label: row::utf8(record, "label")?,
                role: record.try_get("role")?,
                owner: record.try_get("owner")?,
                administratively_revoked: record
                    .try_get::<Option<String>, _>("revoked_device")?
                    .is_some(),
            })
        })
        .collect::<Result<_>>()?;
    let next_cursor = items
        .last()
        .filter(|_| rows.len() > items.len())
        .map(|row| row.id.clone());
    Ok(RecoveryDevices { items, next_cursor })
}

pub async fn reset(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
    password_hash: &str,
) -> Result<RecoveryState> {
    let backend = endpoint.backend;
    let (mut locked, state) = active(endpoint, recovery_id).await?;
    if state.phase == Phase::Reenrollment {
        return Ok(state);
    }
    ensure!(
        state.phase == Phase::Isolated,
        "仅可在隔离阶段重新建立安全授权"
    );
    let mut tx = locked.connection.begin().await?;
    reset::reset(&mut tx, backend, password_hash).await?;
    transition(&mut tx, backend, "reenrollment").await?;
    audit(&mut tx, backend, recovery_id, "recovery_reset", "").await?;
    tx.commit().await?;
    required_state(&mut locked.connection).await
}

/// 待启动后将邀请交给已重新核验的设备，旧证书继续失效。
pub async fn invite(endpoint: Endpoint<'_>, recovery_id: Uuid, device: Uuid) -> Result<Invitation> {
    let backend = endpoint.backend;
    let (mut locked, state) = active(endpoint, recovery_id).await?;
    ensure!(
        matches!(state.phase, Phase::Reenrollment | Phase::Completed),
        "完成安全授权重置后才能签发恢复邀请"
    );
    let id = device.to_string();
    let token = pki::random_secret();
    let expires_at = pki::now() + INVITATION_TTL;
    let mut tx = locked.connection.begin().await?;
    let eligible: Option<String> = sqlx::query_scalar(&sql(backend, "SELECT d.id FROM devices d \
        JOIN device_owners o ON o.device=d.id JOIN accounts a ON a.username=o.owner \
        LEFT JOIN account_access_state s ON s.owner=a.username \
        LEFT JOIN device_access_state z ON z.device=d.id LEFT JOIN device_revocations r ON r.device=d.id \
        WHERE d.id=? AND r.device IS NULL AND COALESCE(z.enabled,1)=1 \
        AND NOT EXISTS(SELECT 1 FROM certificates c WHERE c.device=d.id) \
        AND a.role IN ('admin','maintainer','operator','project') AND COALESCE(s.enabled,1)=1"))
        .bind(&id).fetch_optional(&mut *tx).await?;
    ensure!(
        eligible.is_some(),
        "设备不存在、已有证书、已吊销、被停用或归属账号尚未重新授权"
    );
    sqlx::query(&sql(backend, "DELETE FROM enrollment WHERE device=?"))
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(&sql(
        backend,
        "INSERT INTO enrollment(digest,device,expires) VALUES(?,?,?)",
    ))
    .bind(pki::fingerprint(token.as_bytes()))
    .bind(&id)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    audit(&mut tx, backend, recovery_id, "recovery_invite", &id).await?;
    tx.commit().await?;
    Ok(Invitation { token, expires_at })
}

pub async fn finish(endpoint: Endpoint<'_>, recovery_id: Uuid) -> Result<RecoveryState> {
    let backend = endpoint.backend;
    let (mut locked, state) = active(endpoint, recovery_id).await?;
    if state.phase == Phase::Completed {
        return Ok(state);
    }
    ensure!(
        state.phase == Phase::Reenrollment,
        "完成安全授权重置后才能恢复运行"
    );
    let safe_after = state
        .isolated_at
        .saturating_add(tunnel_protocol::p2p::LEASE_SECONDS);
    ensure!(
        pki::now() >= safe_after,
        "旧直连授权仍在收敛，请等待至 Unix 时间 {safe_after}"
    );
    let mut tx = locked.connection.begin().await?;
    transition(&mut tx, backend, "completed").await?;
    audit(&mut tx, backend, recovery_id, "recovery_finished", "").await?;
    tx.commit().await?;
    required_state(&mut locked.connection).await
}

async fn active(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
) -> Result<(LockedConnection, RecoveryState)> {
    let (report, mut locked) = open(endpoint, true).await?;
    ensure!(
        report.applied_schema == report.target_schema && report.pending_schema.is_none(),
        "请先进入受控恢复并完成结构升级"
    );
    let state = required_state(&mut locked.connection).await?;
    state.require_id(recovery_id)?;
    Ok((locked, state))
}

async fn required_state(connection: &mut AnyConnection) -> Result<RecoveryState> {
    read_state(connection).await?.context("尚未进入受控恢复")
}

async fn transition(tx: &mut Transaction<'_, Any>, backend: Backend, phase: &str) -> Result<()> {
    sqlx::query(&sql(
        backend,
        "UPDATE secure_recovery SET phase=?,updated_at=? WHERE slot=1",
    ))
    .bind(phase)
    .bind(pki::now())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn audit(
    tx: &mut Transaction<'_, Any>,
    backend: Backend,
    recovery_id: Uuid,
    action: &str,
    subject: &str,
) -> Result<()> {
    let statement = sql(
        backend,
        "INSERT INTO operation_audit(happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version) \
        VALUES(?,?,'security','admin',?,'local-cli',?,'controlled_restore',?,'')",
    );
    sqlx::query(&statement)
        .bind(pki::now().saturating_mul(1000))
        .bind(Uuid::new_v4().to_string())
        .bind(subject)
        .bind(action)
        .bind(recovery_id.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn sql(backend: Backend, statement: &str) -> std::borrow::Cow<'_, str> {
    if !matches!(backend, Backend::Postgres) {
        return std::borrow::Cow::Borrowed(statement);
    }
    let mut translated = String::with_capacity(statement.len() + 12);
    for (index, part) in statement.split('?').enumerate() {
        if index > 0 {
            translated.push('$');
            translated.push_str(&index.to_string());
        }
        translated.push_str(part);
    }
    std::borrow::Cow::Owned(translated)
}
