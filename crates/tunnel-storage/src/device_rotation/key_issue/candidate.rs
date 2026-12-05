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
        native_transaction!(tx, connection, {
            if let Some(operation) = &state.operation {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE device_rotation_operations SET status='cancelled',updated_at=?,error=? WHERE id=?",
                )))
                .bind(now)
                .bind("首次部署证书已替换")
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
                 candidate_expires,created_at,updated_at,deadline) VALUES (?,?,'verifying','device_key',?,0,1,'',?,?,?,?,?)",
            )))
            .bind(Uuid::new_v4().to_string())
            .bind(device)
            .bind(&state.actor)
            .bind(fingerprint)
            .bind(issued.expires)
            .bind(now)
            .bind(now)
            .bind(issued.expires)
            .execute(connection)
            .await?;
        });
        self.audit_rotation(tx, device, 1, "device_key_issue", "certificate_issued")
            .await
    }
}
