//! 持永久设备 key 申请候选证书，首次控制连接确认后才替换身份。

use super::*;
use crate::Issued;
use anyhow::ensure;
use std::sync::atomic::{AtomicI64, Ordering};
use std::{fmt, sync::Arc};
use tokio::{sync::OwnedSemaphorePermit, task::JoinSet};
use tunnel_protocol::device_key::{MAX_CSR_BYTES, valid_client_key};

mod candidate;
mod expiry;
pub use expiry::InitialCandidateExpired;

// 每个拒绝分支独立限频，避免容器反复重启刷屏，也不按外部输入分配计数器。
// 仅记录服务端查到的设备编号和固定原因，拒绝响应不向申请方暴露设备状态。
macro_rules! rejected {
    ($device:expr, $reason:literal) => {{
        static NEXT_LOG_AT: AtomicI64 = AtomicI64::new(0);
        let now = pki::now();
        let next = NEXT_LOG_AT.load(Ordering::Relaxed);
        if next <= now
            && NEXT_LOG_AT
                .compare_exchange(next, now + 30, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::debug!(device_id = %$device, reason = $reason, "拒绝设备证书请求");
        }
        anyhow::anyhow!($reason)
    }};
}

/// 仅标记签发任务内部故障，设备请求校验失败仍按拒绝处理。
#[derive(Debug)]
struct DeviceKeyUnavailable;

impl fmt::Display for DeviceKeyUnavailable {
    /// 为内部签发故障提供上下文。
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("设备证书签发服务暂不可用")
    }
}

/// 判断签发是否因数据库或签名服务故障暂不可用。
pub fn is_device_key_unavailable(error: &anyhow::Error) -> bool {
    error.is::<DeviceKeyUnavailable>()
        || error
            .downcast_ref::<sqlx::Error>()
            .is_some_and(|error| !matches!(error, sqlx::Error::RowNotFound))
}

struct KeyIssueState {
    candidate: Option<String>,
    operation: Option<DeviceRotation>,
    actor: String,
}

impl Database {
    /// 验证客户端登记密钥及证书请求，在设备授权和代次允许时交付证书
    pub async fn issue_device_key(
        &self,
        issuer: &Arc<pki::Issuer>,
        device_key: &str,
        csr: String,
        refresh_only: bool,
        signing_permit: OwnedSemaphorePermit,
    ) -> Result<Issued> {
        ensure!(valid_client_key(device_key), "客户端 key 格式无效");
        ensure!(csr.len() <= MAX_CSR_BYTES, "证书申请过大");
        let digest = pki::fingerprint(device_key.as_bytes());
        let device = self
            .device_for_key(&digest)
            .await?
            .ok_or_else(|| rejected!("", "登记密钥无效或已更换"))?;
        ensure!(
            !self.device_admission_blocked(&device).await?,
            rejected!(device, "设备或所属账号当前禁止接入")
        );
        let ((key_digest, request), signing_permit) =
            run_key_issue_blocking(signing_permit, move || {
                let request = pki::DeviceCsr::parse(&csr)?;
                Ok((request.public_key_digest(), request))
            })
            .await?;

        ensure!(
            request.matches_device(&device),
            rejected!(device, "申请设备与登记密钥不匹配")
        );
        let initial = {
            let mut tx = self.begin_native_write().await?;
            let (state, existing) = self
                .prepare_key_issue(&mut tx, &device, &digest, &key_digest, refresh_only)
                .await?;
            tx.commit().await?;
            if let Some(existing) = existing {
                return Ok(existing);
            }
            ensure!(!refresh_only, rejected!(device, "当前公钥无可用的设备证书"));
            state
        };

        let issuer = issuer.clone();
        let subject = device.clone();
        let (issued, _signing_permit) = run_key_issue_blocking(signing_permit, move || {
            issuer
                .device(&subject, request)
                .context(DeviceKeyUnavailable)
        })
        .await?;
        let pki::IssuedDevice {
            chain,
            expires_at: expires,
            fingerprint,
        } = issued;
        let mut tx = self.begin_native_write().await?;
        let (state, existing) = self
            .prepare_key_issue(&mut tx, &device, &digest, &key_digest, refresh_only)
            .await?;
        if let Some(existing) = existing {
            tx.commit().await?;
            return Ok(existing);
        }
        ensure!(
            initial.candidate == state.candidate
                && initial.operation.as_ref().map(|op| &op.id)
                    == state.operation.as_ref().map(|op| &op.id),
            rejected!(device, "设备已有更新的证书申请")
        );
        let issued = Issued { chain, expires };
        self.store_key_candidate(&mut tx, &device, &state, &fingerprint, &key_digest, &issued)
            .await?;
        tx.commit().await?;
        Ok(issued)
    }

    async fn device_for_key(&self, digest: &str) -> Result<Option<String>> {
        let row: Option<(String, String)> = native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT client_id,digest FROM client_keys WHERE digest=?"),
            ))
            .bind(digest)
            .fetch_optional(pool)
            .await?;
            row.map(|row| {
                Ok::<_, sqlx::Error>((row.try_get_unchecked(0)?, row.try_get_unchecked(1)?))
            })
            .transpose()?
        });
        Ok(row.filter(|row| row.1 == digest).map(|row| row.0))
    }

    async fn prepare_key_issue(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        digest: &str,
        key_digest: &str,
        refresh_only: bool,
    ) -> Result<(KeyIssueState, Option<Issued>)> {
        self.lock_device(tx, device).await?;
        self.ensure_device_usable(tx, device).await?;
        let actual: String = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT digest FROM client_keys WHERE client_id=?"),
            ))
            .bind(device)
            .fetch_one(connection)
            .await?
            .try_get_unchecked(0)?
        });
        ensure!(
            actual == digest,
            rejected!(device, "申请期间登记密钥已失效")
        );
        let now = pki::now();
        self.refresh_rotation(tx, device, now).await?;
        let identity = self.identity(tx, device).await?;
        let operation = self.active_rotation(tx, device).await?;
        let active = operation.as_ref().filter(|op| {
            matches!(op.status.as_str(), "verifying" | "needs_attention")
                && op.expected_generation == identity.as_ref().map_or(0, |id| id.generation)
                && (op.source != DEVICE_KEY_SOURCE || (identity.is_none() && op.deadline > now))
        });
        let stored: Option<(String, Issued)> = native_transaction!(tx, connection, {
            let row = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT fingerprint,chain,expires FROM certificates WHERE device=? AND public_key_digest=?",
            )))
            .bind(device)
            .bind(key_digest)
            .fetch_optional(connection)
            .await?;
            row.map(|row| {
                Ok::<_, sqlx::Error>((row.try_get_unchecked(0)?, Issued::from_row(&row)?))
            })
            .transpose()?
        });
        let issued = if let Some((fingerprint, issued)) = stored {
            if !refresh_only && identity.is_none() && issued.expires <= now {
                self.allow_first_native_issue(tx, device, operation.as_ref())
                    .await?;
                if self
                    .expired_initial_candidate(tx, device, &fingerprint, now)
                    .await?
                {
                    return Err(InitialCandidateExpired.into());
                }
            }
            let current = identity
                .as_ref()
                .is_some_and(|id| id.fingerprint == fingerprint);
            let candidate = active.and_then(|op| op.candidate_fingerprint.as_deref())
                == Some(fingerprint.as_str());
            if current && issued.expires <= now {
                return Err(rejected!(
                    device,
                    "已激活的设备证书已过期，需要管理员授权恢复"
                ));
            }
            ensure!(
                (current || candidate) && issued.expires > now,
                rejected!(device, "该申请公钥已经退出接入")
            );
            Some(issued)
        } else {
            None
        };
        if !refresh_only && issued.is_none() {
            if let Some(identity) = &identity {
                if identity.expires_at <= now {
                    return Err(rejected!(device, "设备已有过期身份，需要管理员授权恢复"));
                }
                return Err(rejected!(device, "已上线客户端须使用原设备身份续签"));
            }
            self.allow_first_native_issue(tx, device, operation.as_ref())
                .await?;
        }
        let state = KeyIssueState {
            candidate: active
                .filter(|op| op.source == DEVICE_KEY_SOURCE)
                .and_then(|op| op.candidate_fingerprint.clone()),
            operation,
            actor: device.to_owned(),
        };
        Ok((state, issued))
    }

    async fn allow_first_native_issue(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        operation: Option<&DeviceRotation>,
    ) -> Result<()> {
        let (bundle, mqtt): (Option<String>, Option<String>) =
            native_transaction!(tx, connection, {
                let row = sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                    "SELECT b.fingerprint,m.client_id FROM client_keys k ",
                    "LEFT JOIN client_certificate_bundles b ON b.client_id=k.client_id ",
                    "LEFT JOIN client_mqtt_access m ON m.client_id=k.client_id WHERE k.client_id=?",
                ))))
                .bind(device)
                .fetch_one(connection)
                .await?;
                (row.try_get(0)?, row.try_get(1)?)
            });
        ensure!(
            mqtt.is_none(),
            rejected!(device, "MQTT 客户端须使用已下载的专属证书和私钥")
        );
        // 首次本地申请可替换预置的部署证书，同一设备已有本地候选时仅允许同公钥重试。
        ensure!(
            operation.is_none_or(|op| {
                op.source == DEVICE_KEY_SOURCE
                    && bundle.is_some()
                    && op.candidate_fingerprint == bundle
            }),
            rejected!(device, "设备已有使用其他公钥、等待确认的证书申请")
        );
        Ok(())
    }
}

async fn run_key_issue_blocking<T: Send + 'static>(
    permit: OwnedSemaphorePermit,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<(T, OwnedSemaphorePermit)> {
    // 请求取消时中止未启动的任务，已启动的工作在结束前继续持有签发许可。
    let mut tasks = JoinSet::new();
    tasks.spawn_blocking(move || Ok((work()?, permit)));
    tasks
        .join_next()
        .await
        .context("设备证书签发任务不存在")?
        .context("设备证书签发任务异常退出")
        .context(DeviceKeyUnavailable)?
}
