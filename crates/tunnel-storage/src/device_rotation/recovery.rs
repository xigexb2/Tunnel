//! 为已过期的设备证书登记由管理员签发的下一代候选证书。

use super::*;

impl Database {
    /// 串行核验设备归属、接入状态及活动证书的过期代次。
    pub(crate) async fn lock_expired_certificate(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        device: &str,
        now: i64,
    ) -> Mutation<i64> {
        self.lock_device(tx, device).await?;
        self.owner_matches(tx, owner, device).await?;
        self.ensure_manageable(tx, device).await?;
        if self.device_admission_blocked_in(tx, device).await? {
            return Err(DeviceRotationError::Conflict("设备当前禁止接入"));
        }
        let identity = self
            .identity(tx, device)
            .await?
            .ok_or(DeviceRotationError::Conflict(
                "设备尚未激活证书，请下载首次部署证书",
            ))?;
        if identity.expires_at > now {
            return Err(DeviceRotationError::Conflict(
                "活动证书尚未过期，请使用证书轮换",
            ));
        }
        self.refresh_rotation(tx, device, now).await?;
        Ok(identity.generation)
    }

    /// 持有设备锁时撤销旧候选。新证书仍须完成双向认证才能切换活动代次。
    pub(crate) async fn install_recovery_candidate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        actor: &str,
        key_digest: &str,
        issued: &pki::IssuedDevice,
        now: i64,
    ) -> Mutation<()> {
        let identity = self
            .identity(tx, device)
            .await?
            .ok_or(DeviceRotationError::Missing)?;
        let target = identity
            .generation
            .checked_add(1)
            .context("证书代次已达上限")?;
        if issued.expires_at <= now {
            return Err(DeviceRotationError::Conflict("恢复证书已过期，请重新签发"));
        }
        let active = self.active_rotation(tx, device).await?;
        native_transaction!(tx, connection, {
            if let Some(operation) = &active {
                let query = "UPDATE device_rotation_operations SET status='cancelled',updated_at=?,error=? WHERE id=?";
                sqlx::query(sqlx::AssertSqlSafe(self.sql(query)))
                    .bind(now)
                    .bind("已通过过期恢复替换候选证书")
                    .bind(&operation.id)
                    .execute(&mut *connection)
                    .await?;
            }
            let certificate = "INSERT INTO certificates (fingerprint,device,public_key_digest,chain,expires) VALUES (?,?,?,?,?)";
            sqlx::query(sqlx::AssertSqlSafe(self.sql(certificate)))
                .bind(&issued.fingerprint)
                .bind(device)
                .bind(key_digest)
                .bind(&issued.chain)
                .bind(issued.expires_at)
                .execute(&mut *connection)
                .await?;
            let operation = "INSERT INTO device_rotation_operations
                (id,device,status,source,actor,expected_generation,target_generation,old_fingerprint,candidate_fingerprint,
                 candidate_expires,created_at,updated_at,deadline) VALUES (?,?,'verifying','manual',?,?,?,?,?,?,?,?,?)";
            sqlx::query(sqlx::AssertSqlSafe(self.sql(operation)))
                .bind(Uuid::new_v4().to_string())
                .bind(device)
                .bind(actor)
                .bind(identity.generation)
                .bind(target)
                .bind(&identity.fingerprint)
                .bind(&issued.fingerprint)
                .bind(issued.expires_at)
                .bind(now)
                .bind(now)
                .bind(issued.expires_at)
                .execute(connection)
                .await?;
        });
        self.audit_rotation(
            tx,
            device,
            target,
            "device_rotate",
            "expired_certificate_recovery",
        )
        .await?;
        Ok(())
    }
}
