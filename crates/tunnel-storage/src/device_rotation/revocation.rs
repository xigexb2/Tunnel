//! 紧急吊销按稳定设备编号生效，覆盖现有证书、候选代次及设备 key。

use super::*;

/// 设备永久吊销记录，保存操作人、原因和 Unix 秒时间
#[derive(Serialize)]
pub struct DeviceRevocation {
    pub actor: String,
    pub revoked_at: i64,
    pub generation: i64,
    pub fingerprint: Option<String>,
}

impl Database {
    /// 在 TLS 已验证证书的前提下定位设备，用于登记在途字节流。
    pub async fn certificate_device(&self, fingerprint: &str) -> Result<String> {
        let query = format!(
            "SELECT d.id FROM certificates c JOIN clients d ON d.id=c.device {}
             WHERE (t.state_value IS NULL OR t.state_value=?) AND c.fingerprint=? AND c.expires>?",
            self.client_type_join()
        );
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(crate::device_key::client_type::NAMESPACE.as_bytes())
                .bind(crate::ClientType::Native.bytes())
                .bind(fingerprint)
                .bind(pki::now())
                .fetch_one(pool)
                .await?
                .try_get_unchecked(0)?
        }))
    }

    /// 以持久状态判定设备是否已被永久吊销。
    pub async fn device_revoked(&self, device: &str) -> Result<bool> {
        Ok(native_read!(self, pool, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(
                self.sql("SELECT revoked_at FROM device_revocations WHERE device=?"),
            ))
            .bind(device)
            .fetch_optional(pool)
            .await?
        })
        .is_some())
    }

    /// 读取设备的永久吊销记录，未吊销时返回空值
    pub(super) async fn device_revocation(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<Option<DeviceRevocation>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(
                self.sql("SELECT * FROM device_revocations WHERE device=?"),
            ))
            .bind(device)
            .fetch_optional(connection)
            .await?
        }))
    }

    /// 原生证书签发与持钥确认只接受当前允许接入的原生客户端。
    pub(crate) async fn ensure_device_usable(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<()> {
        anyhow::ensure!(
            self.client_type_in(tx, device).await? == crate::ClientType::Native,
            "该客户端类型不支持原生证书"
        );
        anyhow::ensure!(
            !self.device_admission_blocked_in(tx, device).await?,
            "设备当前禁止接入"
        );
        Ok(())
    }

    /// 设备归属核验后才报告原生证书操作适用的客户端类型。
    pub(super) async fn ensure_native_rotation(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Mutation<()> {
        if self.client_type_in(tx, device).await? != crate::ClientType::Native {
            return Err(DeviceRotationError::Conflict("该客户端类型不支持原生证书"));
        }
        Ok(())
    }

    /// 轮换写操作要求原生客户端尚未被永久吊销。
    pub(super) async fn ensure_manageable(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Mutation<()> {
        self.ensure_native_rotation(tx, device).await?;
        if self.device_revocation(tx, device).await?.is_some() {
            return Err(DeviceRotationError::Conflict("设备已吊销，需要重新注册"));
        }
        Ok(())
    }

    /// 串行化同设备签发和吊销。再次提交时返回首次吊销记录。
    pub async fn revoke_device(
        &self,
        owner: &str,
        actor: &str,
        device: &str,
    ) -> Mutation<DeviceRevocation> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.owner_matches(&mut tx, owner, device).await?;
        if let Some(record) = self.device_revocation(&mut tx, device).await? {
            tx.commit().await?;
            return Ok(record);
        }
        let identity = self.identity(&mut tx, device).await?;
        let record = DeviceRevocation {
            actor: actor.to_owned(),
            revoked_at: pki::now(),
            generation: identity.as_ref().map_or(0, |identity| identity.generation),
            fingerprint: identity.map(|identity| identity.fingerprint),
        };
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "INSERT INTO device_revocations (device,actor,revoked_at,generation,fingerprint) VALUES (?,?,?,?,?)",
        )))
        .bind(device).bind(&record.actor).bind(record.revoked_at)
        .bind(record.generation).bind(&record.fingerprint)
        .execute(connection).await?;
        });
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM client_keys WHERE client_id=?"),
            ))
            .bind(device)
            .execute(connection)
            .await?;
        });
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "UPDATE device_rotation_operations SET status='failed',updated_at=?,error='设备已紧急吊销' \
             WHERE device=? AND status IN ('waiting_client','verifying','draining','needs_attention')",
        )))
        .bind(record.revoked_at).bind(device).execute(connection).await?;
        });
        self.audit_rotation(
            &mut tx,
            device,
            record.generation,
            "device_revoked",
            "emergency",
        )
        .await?;
        tx.commit().await?;
        Ok(record)
    }
}
