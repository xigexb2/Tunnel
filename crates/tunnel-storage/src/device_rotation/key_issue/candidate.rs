//! 持久化待确认的设备证书及对应的轮换操作。

use super::*;

impl Database {
    /// 新客户端的首张证书随注册事务落库，上线时沿用现有的持钥确认流程。
    pub(crate) async fn install_initial_device_certificate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        key_digest: &str,
        issued: &pki::IssuedDevice,
    ) -> Result<()> {
        self.write_initial_candidate(tx, device, key_digest, issued, None)
            .await
    }

    async fn write_initial_candidate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        key_digest: &str,
        issued: &pki::IssuedDevice,
        operation: Option<DeviceRotation>,
    ) -> Result<()> {
        let state = KeyIssueState {
            identity: None,
            candidate: None,
            operation,
            actor: String::new(),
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
        previous: &str,
        key_digest: &str,
        issued: &pki::IssuedDevice,
    ) -> Result<()> {
        ensure!(
            self.identity(tx, device).await?.is_none(),
            "已上线客户端不能通过下载更换证书"
        );
        ensure!(
            self.unused_first_certificate_can_refresh(tx, device, previous, pki::now())
                .await?,
            "客户端已有可用的证书申请"
        );
        let operation = self.active_rotation(tx, device).await?;
        self.write_initial_candidate(tx, device, key_digest, issued, operation)
            .await
    }

    pub(crate) async fn unused_first_certificate_can_refresh(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        previous: &str,
        now: i64,
    ) -> Result<bool> {
        self.refresh_rotation(tx, device, now).await?;
        // 已持钥的原生候选不受部署 ZIP 的下载影响。
        Ok(self
            .active_rotation(tx, device)
            .await?
            .is_none_or(|operation| {
                operation.source == DEVICE_KEY_SOURCE
                    && operation.actor.is_empty()
                    && operation.expected_generation == 0
                    && operation.candidate_fingerprint.as_deref() == Some(previous)
            }))
    }

    pub(super) async fn store_key_candidate(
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
                        Some(if state.actor.is_empty() {
                            "旧部署证书已替换"
                        } else {
                            "设备 key 已发起迁移"
                        }),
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
                 candidate_expires,created_at,updated_at,deadline) VALUES (?,?,'verifying','device_key',?,?,?,?,?,?,?,?,?)",
            )))
            .bind(Uuid::new_v4().to_string())
            .bind(device)
            .bind(&state.actor)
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
