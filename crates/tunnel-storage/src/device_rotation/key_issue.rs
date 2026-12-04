//! 持永久设备 key 申请候选证书，首次控制连接确认后才替换身份。

use super::*;
use crate::Issued;
use anyhow::ensure;
use std::sync::Arc;
use tokio::{sync::OwnedSemaphorePermit, task::JoinSet};
use tunnel_protocol::device_key::{MAX_CSR_BYTES, valid_client_key};

mod candidate;
mod expiry;
pub use expiry::InitialCandidateExpired;

struct KeyIssueState {
    identity: Option<Identity>,
    candidate: Option<String>,
    operation: Option<DeviceRotation>,
    actor: String,
}

impl KeyIssueState {
    fn generation(&self) -> i64 {
        self.identity.as_ref().map_or(0, |id| id.generation)
    }
}

impl Database {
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
            .context("设备 key 无效")?;
        ensure!(
            !self.device_admission_blocked(&device).await?,
            "设备当前禁止接入"
        );
        let ((key_digest, request), signing_permit) =
            run_key_issue_blocking(signing_permit, move || {
                let request = pki::DeviceCsr::parse(&csr)?;
                Ok((request.public_key_digest(), request))
            })
            .await?;

        let initial = {
            let mut tx = self.begin_native_write().await?;
            let (state, existing) = self
                .prepare_key_issue(&mut tx, &device, &digest, &key_digest, refresh_only)
                .await?;
            tx.commit().await?;
            if let Some(existing) = existing {
                return Ok(existing);
            }
            ensure!(!refresh_only, "当前公钥无可用的设备证书");
            state
        };

        let issuer = issuer.clone();
        let subject = device.clone();
        let (issued, _signing_permit) =
            run_key_issue_blocking(signing_permit, move || issuer.device(&subject, request))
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
            initial.generation() == state.generation()
                && initial.candidate == state.candidate
                && initial.operation.as_ref().map(|op| &op.id)
                    == state.operation.as_ref().map(|op| &op.id),
            "设备已有更新的证书申请"
        );
        let issued = Issued { chain, expires };
        if let Some(identity) = &state.identity {
            let operation = state
                .operation
                .as_ref()
                .filter(|op| op.permits_pqc_migration(identity, pki::now()))
                .context("当前代次的 PQC 迁移授权已失效")?;
            self.store_pqc_migration_candidate(
                &mut tx,
                operation,
                &device,
                &fingerprint,
                &key_digest,
                &issued,
            )
            .await?;
        } else {
            self.store_key_candidate(&mut tx, &device, &state, &fingerprint, &key_digest, &issued)
                .await?;
        }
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
        ensure!(actual == digest, "设备 key 已失效");
        let now = pki::now();
        self.refresh_rotation(tx, device, now).await?;
        let identity = self.identity(tx, device).await?;
        let operation = self.active_rotation(tx, device).await?;
        let active = operation.as_ref().filter(|op| {
            matches!(op.status.as_str(), "verifying" | "needs_attention")
                && op.expected_generation == identity.as_ref().map_or(0, |id| id.generation)
                && (op.source != DEVICE_KEY_SOURCE || op.deadline > now)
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
            ensure!(
                (current || candidate) && issued.expires > now,
                "该申请公钥已经退出接入"
            );
            Some(issued)
        } else {
            None
        };
        if !refresh_only && issued.is_none() {
            if let Some(identity) = &identity {
                ensure!(
                    operation
                        .as_ref()
                        .is_some_and(|op| op.permits_pqc_migration(identity, now)),
                    "已上线客户端须使用活动证书续签或取得当前代次的 PQC 迁移授权"
                );
                self.ensure_pqc_migration_uses_native(tx, device).await?;
            } else {
                self.allow_first_native_issue(tx, device, operation.as_ref())
                    .await?;
            }
        }
        let state = KeyIssueState {
            identity,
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
        ensure!(mqtt.is_none(), "MQTT 客户端须使用已下载的专属证书和私钥");
        // 首次本地申请可替换预置的部署证书，同一设备已有本地候选时仅允许同公钥重试。
        ensure!(
            operation.is_none_or(|op| {
                op.source == DEVICE_KEY_SOURCE
                    && bundle.is_some()
                    && op.candidate_fingerprint == bundle
            }),
            "设备已有等待确认的证书申请"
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
        .context("设备证书签发任务异常退出")?
}
