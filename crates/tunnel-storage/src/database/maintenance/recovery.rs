//! 旧备份只开放离线恢复命令，完整撤权后才允许业务启动。

mod lifecycle;
mod reset;
mod verification;

pub use lifecycle::enter;
pub(super) use lifecycle::seal_cold_import;
pub use verification::verify_managed;

use super::{Endpoint, LockedConnection, open};
use crate::{
    Backend, DeviceKeyCipher,
    database::connection::{MaintenanceConnection, MaintenanceSession, RuntimeConnection},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::SqliteConnection;
use tunnel_pki as pki;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS secure_recovery (
    slot BIGINT PRIMARY KEY CHECK(slot=1), recovery_id VARCHAR(36) NOT NULL,
    phase VARCHAR(16) NOT NULL, isolated_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
)";
pub(crate) const BLOCKING_SLOT_SQL: &str =
    "SELECT slot FROM secure_recovery WHERE slot=1 AND phase<>'completed'";
const SELECT: &str =
    "SELECT recovery_id,phase,isolated_at,updated_at FROM secure_recovery WHERE slot=1";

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

/// 受控恢复的编号、阶段与 Unix 秒时间戳，阶段未完成时限制正常数据库准入
#[derive(Serialize)]
pub struct RecoveryState {
    recovery_id: Uuid,
    phase: Phase,
    isolated_at: i64,
    updated_at: i64,
}

/// 恢复期间可检查的历史设备，归属可能已缺失，永久吊销状态独立保留
#[derive(Serialize)]
pub struct RecoveryDevice {
    id: String,
    label: String,
    owner: Option<String>,
    administratively_revoked: bool,
}

/// 按设备标识排序的恢复分页，下一页游标为空表示已返回最后一页
#[derive(Serialize)]
pub struct RecoveryDevices {
    items: Vec<RecoveryDevice>,
    next_cursor: Option<String>,
}

/// 受控恢复签发的设备登记密钥，交付后由调用方按敏感数据保存
pub struct RecoveryDeviceKey {
    pub device_key: String,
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

/// 拒绝在受控恢复处于活动阶段时使用正常业务连接
pub(crate) async fn ensure_inactive(connection: &mut impl RuntimeConnection) -> Result<()> {
    connection.verify_recovery_idle().await
}

/// 在 SQLite 快照记入新的封存恢复编号，原业务数据库连接不参与此写入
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

/// 读取数据库中现有的恢复记录，未启动恢复时返回空值
pub(super) async fn read_state(
    connection: &mut MaintenanceConnection,
) -> Result<Option<RecoveryState>> {
    let row = connection.session().fetch_optional(SELECT, &[]).await?;
    row.map(|record| {
        let recovery_id = record.required_text(0)?;
        let phase = record.required_text(1)?;
        Ok(RecoveryState {
            recovery_id: Uuid::parse_str(&recovery_id).context("恢复编号无效")?,
            phase: Phase::parse(&phase)?,
            isolated_at: record.required_number(2)?,
            updated_at: record.required_number(3)?,
        })
    })
    .transpose()
}

/// 以只读预检取得当前恢复状态，未登记时返回空值
pub async fn status(endpoint: Endpoint<'_>) -> Result<Option<RecoveryState>> {
    Ok(super::inspect(endpoint).await?.secure_recovery)
}

/// 按恢复编号查询设备，分页游标和归属状态来自同一恢复数据库
pub async fn devices(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
    after: Option<Uuid>,
) -> Result<RecoveryDevices> {
    let backend = endpoint.backend;
    let (mut locked, _) = active(endpoint, recovery_id).await?;
    let after = after.map(|id| id.to_string()).unwrap_or_default();
    let query = sql(
        backend,
        "SELECT d.id,d.label,o.owner,r.device AS revoked_device \
        FROM clients d LEFT JOIN client_owners o ON o.client_id=d.id \
        LEFT JOIN device_revocations r ON r.device=d.id WHERE d.id>? ORDER BY d.id LIMIT 101",
    );
    let rows = locked
        .connection
        .session()
        .fetch_all(&query, &[after.as_str().into()])
        .await?;
    let items: Vec<RecoveryDevice> = rows
        .iter()
        .take(100)
        .map(|record| -> Result<_> {
            Ok(RecoveryDevice {
                id: record.required_text(0)?,
                label: record.required_text(1)?,
                owner: record.text(2)?,
                administratively_revoked: record.text(3)?.is_some(),
            })
        })
        .collect::<Result<_>>()?;
    let next_cursor = items
        .last()
        .filter(|_| rows.len() > items.len())
        .map(|row| row.id.clone());
    Ok(RecoveryDevices { items, next_cursor })
}

/// 验证恢复编号后在排他会话中执行安全材料重置
pub async fn reset(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
    password_hash: &str,
    reset_compat: impl FnOnce(&DeviceKeyCipher, &[u8]) -> Result<Vec<u8>>,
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
    let mut tx = locked.connection.begin(false).await?;
    let session = &mut tx.session();
    reset::reset(session, backend, password_hash).await?;
    reset::compat_clients(session, backend, reset_compat).await?;
    transition(session, backend, "reenrollment").await?;
    audit(session, backend, recovery_id, "recovery_reset", "").await?;
    tx.commit().await?;
    required_state(&mut locked.connection).await
}

/// 安全重置后为重新核验的设备签发永久 key，重复操作读取同一凭据。
pub async fn issue_device_key(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
    device: Uuid,
) -> Result<RecoveryDeviceKey> {
    let backend = endpoint.backend;
    let (mut locked, state) = active(endpoint, recovery_id).await?;
    ensure!(
        matches!(state.phase, Phase::Reenrollment | Phase::Completed),
        "完成安全授权重置后才能签发设备 key"
    );
    let (namespace, key) = crate::DEVICE_KEY_SECRET;
    let key = Zeroizing::new(
        locked
            .connection
            .session()
            .runtime_bytes(namespace, key)
            .await?,
    );
    let cipher = DeviceKeyCipher::new(&key)?;
    let id = device.to_string();
    let mut tx = locked.connection.begin(false).await?;
    let session = &mut tx.session();
    let eligible = session.fetch_optional(&sql(backend, "SELECT d.id FROM clients d \
        JOIN client_owners o ON o.client_id=d.id JOIN accounts a ON a.username=o.owner \
        LEFT JOIN account_access_state s ON s.owner=a.username \
        LEFT JOIN device_access_state z ON z.device=d.id LEFT JOIN device_revocations r ON r.device=d.id \
        WHERE d.id=? AND r.device IS NULL AND COALESCE(z.enabled,1)=1 \
        AND NOT EXISTS(SELECT 1 FROM certificates c WHERE c.device=d.id) \
        AND a.role IN ('admin','user') AND COALESCE(s.enabled,1)=1"),
        &[id.as_str().into()]).await?;
    ensure!(
        eligible.is_some(),
        "设备不存在、已有证书、已吊销、被停用或归属账号尚未重新授权"
    );
    let existing = session
        .fetch_optional(
            &sql(
                backend,
                "SELECT sealed_key FROM client_keys WHERE client_id=?",
            ),
            &[id.as_str().into()],
        )
        .await?;
    let device_key = if let Some(row) = existing {
        cipher.open(&id, &row.required_text(0)?)?
    } else {
        let key = crate::device_key::generate_client_key()?;
        let digest = pki::fingerprint(key.as_bytes());
        let sealed = cipher.seal(&id, &key)?;
        session
            .execute(
                &sql(
                    backend,
                    "INSERT INTO client_keys(client_id,digest,sealed_key) VALUES(?,?,?)",
                ),
                &[
                    id.as_str().into(),
                    digest.as_str().into(),
                    sealed.as_str().into(),
                ],
            )
            .await?;
        key
    };
    audit(session, backend, recovery_id, "recovery_device_key", &id).await?;
    tx.commit().await?;
    Ok(RecoveryDeviceKey { device_key })
}

/// 结束当前恢复阶段并更新持久标记，以便服务重新获得数据库准入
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
    let mut tx = locked.connection.begin(false).await?;
    let session = &mut tx.session();
    transition(session, backend, "completed").await?;
    audit(session, backend, recovery_id, "recovery_finished", "").await?;
    tx.commit().await?;
    required_state(&mut locked.connection).await
}

async fn active(
    endpoint: Endpoint<'_>,
    recovery_id: Uuid,
) -> Result<(LockedConnection, RecoveryState)> {
    let (report, mut locked) = open(endpoint, true).await?;
    ensure!(
        report.schema_ready == Some(true),
        "安全恢复要求已初始化的当前数据库格式"
    );
    let state = required_state(&mut locked.connection).await?;
    state.require_id(recovery_id)?;
    Ok((locked, state))
}

async fn required_state(connection: &mut MaintenanceConnection) -> Result<RecoveryState> {
    read_state(connection).await?.context("尚未进入受控恢复")
}

async fn transition(tx: &mut MaintenanceSession<'_>, backend: Backend, phase: &str) -> Result<()> {
    tx.execute(
        &sql(
            backend,
            "UPDATE secure_recovery SET phase=?,updated_at=? WHERE slot=1",
        ),
        &[phase.into(), pki::now().into()],
    )
    .await?;
    Ok(())
}

async fn audit(
    tx: &mut MaintenanceSession<'_>,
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
    tx.execute(
        &statement,
        &[
            pki::now().saturating_mul(1000).into(),
            Uuid::new_v4().to_string().as_str().into(),
            subject.into(),
            action.into(),
            recovery_id.to_string().as_str().into(),
        ],
    )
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
