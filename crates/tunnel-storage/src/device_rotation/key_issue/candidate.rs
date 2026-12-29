//! 持久化待确认的设备证书及对应的轮换操作。

use super::*;

impl Database {
    /// 更换登记密钥或重新领证时撤销旧身份、候选证书及可下载的私钥。
    ///
    /// 调用方持有设备写锁，与上线确认、续签、恢复及吊销互斥。
    /// 保留证书和操作历史，确保旧公钥不能再用作新的领证请求。
    pub(crate) async fn retire_client_credentials(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        reason: &'static str,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "UPDATE device_rotation_operations SET status='cancelled',updated_at=?,error=? ",
                "WHERE device=? AND status IN ('waiting_client','verifying','draining','needs_attention')",
            ))))
            .bind(pki::now())
            .bind(reason)
            .bind(device)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM device_identities WHERE device=?"),
            ))
            .bind(device)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM client_certificate_bundles WHERE client_id=?"),
            ))
            .bind(device)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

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
        if let Some(operation) = operation {
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE device_rotation_operations SET status='cancelled',updated_at=?,error=? WHERE id=?",
                )))
                .bind(pki::now())
                .bind("首次部署证书已替换")
                .bind(operation.id)
                .execute(connection)
                .await?;
            });
        }
        self.store_key_candidate(tx, device, "", key_digest, issued)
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

    /// 原生申请的操作者为设备编号，管理台预签发时留空，区分两种私钥归属。
    pub(super) async fn store_key_candidate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        actor: &str,
        key_digest: &str,
        issued: &pki::IssuedDevice,
    ) -> Result<()> {
        let now = pki::now();
        ensure!(issued.expires_at > now, "设备证书已经过期");
        // 只有完成持钥确认才会写入排空时间。重新领证延续已确认代次，
        // 避免旧的轮换重试或携带过时代次的管理操作落到新身份。
        let previous = native_transaction!(tx, connection, {
            sqlx::query_scalar::<_, Option<i64>>(sqlx::AssertSqlSafe(self.sql(
                "SELECT MAX(target_generation) FROM device_rotation_operations WHERE device=? AND drain_until IS NOT NULL",
            )))
            .bind(device)
            .fetch_one(connection)
            .await?
        });
        let target = previous
            .unwrap_or_default()
            .checked_add(1)
            .context("证书代次已达上限")?;
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO certificates (fingerprint,device,public_key_digest,chain,expires) VALUES (?,?,?,?,?)",
            )))
            .bind(&issued.fingerprint)
            .bind(device)
            .bind(key_digest)
            .bind(&issued.chain)
            .bind(issued.expires_at)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO device_rotation_operations
                 (id,device,status,source,actor,expected_generation,target_generation,old_fingerprint,candidate_fingerprint,
                 candidate_expires,created_at,updated_at,deadline) VALUES (?,?,'verifying','device_key',?,0,?,'',?,?,?,?,?)",
            )))
            .bind(Uuid::new_v4().to_string())
            .bind(device)
            .bind(actor)
            .bind(target)
            .bind(&issued.fingerprint)
            .bind(issued.expires_at)
            .bind(now)
            .bind(now)
            .bind(issued.expires_at)
            .execute(connection)
            .await?;
        });
        self.audit_rotation(tx, device, target, "device_key_issue", "certificate_issued")
            .await
    }
}
