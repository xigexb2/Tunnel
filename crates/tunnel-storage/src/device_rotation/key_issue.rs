//! 持永久设备 key 申请候选证书，首次控制连接确认后才替换身份。

use super::*;
use crate::Issued;
use anyhow::ensure;
use std::sync::Arc;
use tokio::{sync::OwnedSemaphorePermit, task::JoinSet};
use tunnel_protocol::device_key::{MAX_CSR_BYTES, valid_client_key};

struct KeyIssueState {
    identity: Option<Identity>,
    candidate: Option<String>,
    operation: Option<DeviceRotation>,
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
            initial.generation() == state.generation() && initial.candidate == state.candidate,
            "设备已有更新的证书申请"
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
        if !refresh_only {
            let has_bundle = native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(
                    self.sql("SELECT 1 FROM client_certificate_bundles WHERE client_id=?"),
                ))
                .bind(device)
                .fetch_optional(connection)
                .await?
                .is_some()
            });
            ensure!(!has_bundle, "该客户端需要使用已下载的专属证书和私钥");
        }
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
        let state = KeyIssueState {
            identity,
            candidate: active
                .filter(|op| op.source == DEVICE_KEY_SOURCE)
                .and_then(|op| op.candidate_fingerprint.clone()),
            operation,
        };
        Ok((state, issued))
    }

    /// 新客户端的首张证书随注册事务落库，上线时沿用现有的持钥确认流程。
    pub(crate) async fn install_initial_device_certificate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        key_digest: &str,
        issued: &pki::IssuedDevice,
    ) -> Result<()> {
        let state = KeyIssueState {
            identity: None,
            candidate: None,
            operation: None,
        };
        self.store_key_candidate(
            tx,
            device,
            &state,
            &issued.fingerprint,
            key_digest,
            &Issued {
                chain: issued.chain.clone(),
                expires: issued.expires_at,
            },
        )
        .await
    }

    pub(crate) async fn refresh_unused_device_certificate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        key_digest: &str,
        issued: &pki::IssuedDevice,
    ) -> Result<()> {
        ensure!(
            self.identity(tx, device).await?.is_none(),
            "已上线客户端不能通过下载更换证书"
        );
        self.refresh_rotation(tx, device, pki::now()).await?;
        ensure!(
            self.active_rotation(tx, device).await?.is_none(),
            "客户端已有可用的证书申请"
        );
        self.install_initial_device_certificate(tx, device, key_digest, issued)
            .await
    }

    async fn store_key_candidate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        state: &KeyIssueState,
        fingerprint: &str,
        key_digest: &str,
        issued: &Issued,
    ) -> Result<()> {
        let now = pki::now();
        ensure!(issued.expires > now, "设备证书已经过期");
        let generation = state.generation();
        let target = generation.checked_add(1).context("证书代次已达上限")?;
        native_transaction!(tx, connection, {
            if let Some(operation) = &state.operation {
                let (status, drain_until, error) = if operation.status == "draining" {
                    ("succeeded", Some(now), operation.error.as_deref())
                } else {
                    (
                        "cancelled",
                        operation.drain_until,
                        Some("设备 key 已发起迁移"),
                    )
                };
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE device_rotation_operations SET status=?,updated_at=?,drain_until=?,error=? WHERE id=?",
                )))
                .bind(status)
                .bind(now)
                .bind(drain_until)
                .bind(error)
                .bind(&operation.id)
                .execute(&mut *connection)
                .await?;
            }
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO certificates (fingerprint,device,public_key_digest,chain,expires) VALUES (?,?,?,?,?)",
            )))
            .bind(fingerprint)
            .bind(device)
            .bind(key_digest)
            .bind(&issued.chain)
            .bind(issued.expires)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO device_rotation_operations
                 (id,device,status,source,actor,expected_generation,target_generation,old_fingerprint,candidate_fingerprint,
                 candidate_expires,created_at,updated_at,deadline) VALUES (?,?,'verifying','device_key','',?,?,?,?,?,?,?,?)",
            )))
            .bind(Uuid::new_v4().to_string())
            .bind(device)
            .bind(generation)
            .bind(target)
            .bind(state.identity.as_ref().map_or("", |id| id.fingerprint.as_str()))
            .bind(fingerprint)
            .bind(issued.expires)
            .bind(now)
            .bind(now)
            .bind(issued.expires)
            .execute(connection)
            .await?;
        });
        self.audit_rotation(tx, device, target, "device_key_issue", "certificate_issued")
            .await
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
