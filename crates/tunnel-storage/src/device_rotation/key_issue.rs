//! 原生客户端凭登记密钥重新领证。新候选落库即撤销旧身份，持钥确认后激活新身份。

use super::*;
use crate::Issued;
use anyhow::ensure;
use std::sync::atomic::{AtomicI64, Ordering};
use std::{fmt, sync::Arc};
use tokio::{sync::OwnedSemaphorePermit, task::JoinSet};
use tunnel_protocol::device_key::{MAX_CSR_BYTES, valid_client_key};

mod candidate;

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

/// 沿用原有线协议，提示客户端丢弃已退役或过期的申请公钥并用新密钥对重试。
#[derive(Debug)]
pub struct InitialCandidateExpired;

impl fmt::Display for InitialCandidateExpired {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("设备证书已过期或退出接入，请使用新公钥重新申请")
    }
}

impl std::error::Error for InitialCandidateExpired {}

/// 事务外签名期间，其他操作可能已确认、轮换或重新签发设备证书。
#[derive(PartialEq, Eq)]
struct KeyIssueState {
    current: Option<String>,
    operation: Option<String>,
    candidate: Option<String>,
}

impl Database {
    /// 验证登记密钥和持钥签名，重复请求返回原证书，刷新口令绝不改变身份。
    ///
    /// 仅新签发在签名完成后等待网关的提交许可。提交成功后将设备编号和许可
    /// 一起交回调用方，旧会话清退前不得释放许可，以免误断刚接入的新身份。
    pub async fn issue_device_key<G>(
        &self,
        issuer: &Arc<pki::Issuer>,
        device_key: &str,
        csr: String,
        refresh_only: bool,
        signing_permit: OwnedSemaphorePermit,
        commit_gate: impl Future<Output = G>,
    ) -> Result<(Issued, Option<(String, G)>)> {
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
                .prepare_key_issue(
                    &mut tx,
                    &device,
                    &digest,
                    &key_digest,
                    refresh_only,
                    issuer.fingerprint(),
                )
                .await?;
            tx.commit().await?;
            if let Some(existing) = existing {
                return Ok((existing, None));
            }
            state
        };

        let issuer_fingerprint = issuer.fingerprint().to_owned();
        let issuer = issuer.clone();
        let subject = device.clone();
        let (issued, _signing_permit) = run_key_issue_blocking(signing_permit, move || {
            issuer
                .device(&subject, request)
                .context(DeviceKeyUnavailable)
        })
        .await?;
        let guard = commit_gate.await;
        let mut tx = self.begin_native_write().await?;
        let (state, existing) = self
            .prepare_key_issue(
                &mut tx,
                &device,
                &digest,
                &key_digest,
                refresh_only,
                &issuer_fingerprint,
            )
            .await?;
        if let Some(existing) = existing {
            tx.commit().await?;
            return Ok((existing, None));
        }
        ensure!(
            initial == state,
            rejected!(device, "设备已有更新的证书申请")
        );
        // 新候选和旧凭据撤销必须同时提交。签名失败或并发冲突时保留原身份。
        self.retire_client_credentials(&mut tx, &device, "设备已重新登记，旧设备凭据已失效")
            .await?;
        self.store_key_candidate(&mut tx, &device, &device, &key_digest, &issued)
            .await?;
        tx.commit().await?;
        let certificate = Issued {
            chain: issued.chain,
            expires: issued.expires_at,
        };
        Ok((certificate, Some((device, guard))))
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
        issuer_fingerprint: &str,
    ) -> Result<(KeyIssueState, Option<Issued>)> {
        self.lock_device(tx, device).await?;
        self.ensure_device_usable(tx, device).await?;
        let (actual, mqtt): (String, Option<String>) = native_transaction!(tx, connection, {
            let row = sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT k.digest,m.client_id FROM client_keys k ",
                "LEFT JOIN client_mqtt_access m ON m.client_id=k.client_id WHERE k.client_id=?",
            ))))
            .bind(device)
            .fetch_one(connection)
            .await?;
            (row.try_get_unchecked(0)?, row.try_get_unchecked(1)?)
        });
        ensure!(
            actual == digest,
            rejected!(device, "申请期间登记密钥已失效")
        );
        ensure!(
            mqtt.is_none(),
            rejected!(device, "MQTT 客户端须使用已下载的专属证书和私钥")
        );
        let now = pki::now();
        self.refresh_rotation(tx, device, now).await?;
        let identity = self.identity(tx, device).await?;
        let operation = self.active_rotation(tx, device).await?;
        let active = operation.as_ref().filter(|op| {
            matches!(op.status.as_str(), "verifying" | "needs_attention")
                && op.expected_generation == identity.as_ref().map_or(0, |id| id.generation)
                && if op.source == DEVICE_KEY_SOURCE {
                    identity.is_none() && op.deadline > now
                } else {
                    identity.is_some()
                }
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
            // 证书代次随 Tunnel CA 变化时，刷新请求不得继续复用旧叶证书。
            // 解析失败也按旧证书处理，后续由合法登记 key 触发重新申领，
            // 不能把损坏的历史证书当作当前身份返回。
            let current_issuer = pki::device_certificate_issuer_fingerprint(&issued.chain)
                .is_ok_and(|value| value == issuer_fingerprint);
            let current = identity.as_ref().is_some_and(|id| {
                id.fingerprint == fingerprint && id.expires_at > now && current_issuer
            });
            let candidate = active.and_then(|op| op.candidate_fingerprint.as_deref())
                == Some(fingerprint.as_str())
                && current_issuer;
            if (!current && !candidate) || issued.expires <= now {
                // 旧公钥只能触发换钥提示，重放旧申请不得覆盖活动设备。
                if refresh_only {
                    return Err(rejected!(device, "该申请公钥已经退出接入"));
                }
                return Err(InitialCandidateExpired.into());
            }
            Some(issued)
        } else {
            ensure!(!refresh_only, rejected!(device, "当前公钥无可用的设备证书"));
            None
        };
        let state = KeyIssueState {
            current: identity.map(|id| id.fingerprint),
            operation: operation.as_ref().map(|op| op.id.clone()),
            candidate: operation.and_then(|op| op.candidate_fingerprint),
        };
        Ok((state, issued))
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
