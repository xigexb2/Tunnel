//! 通过显式管理授权，将已上线设备的传统证书迁移为 ML-DSA-65。

use super::*;
use crate::Issued;

impl DeviceRotation {
    pub(super) fn is_pqc_migration(&self) -> bool {
        self.source == DEVICE_KEY_SOURCE && self.expected_generation > 0 && !self.actor.is_empty()
    }

    pub(super) fn permits_pqc_migration(&self, identity: &Identity, now: i64) -> bool {
        self.is_pqc_migration()
            && self.status == "waiting_client"
            && self.expected_generation == identity.generation
            && self.old_fingerprint == identity.fingerprint
            && self.deadline > now
    }
}

impl Database {
    /// 将迁移授权绑定到所属账号下设备的现有证书代次。
    pub async fn start_pqc_device_migration(
        &self,
        owner: &str,
        device: &str,
        expected: i64,
        key: Option<Uuid>,
    ) -> Mutation<DeviceRotation> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.owner_matches(&mut tx, owner, device).await?;
        self.ensure_manageable(&mut tx, device).await?;
        self.ensure_device_usable(&mut tx, device).await?;
        let now = pki::now();
        self.refresh_rotation(&mut tx, device, now).await?;
        let identity = self.identity(&mut tx, device).await?;
        let key = key.map(|key| key.to_string());
        if let Some(key) = key.as_deref()
            && let Some(operation) = self.rotation_for_request(&mut tx, device, key).await?
        {
            if operation.expected_generation != expected || !operation.is_pqc_migration() {
                return Err(DeviceRotationError::Conflict(
                    "相同幂等键绑定了其他证书代次或轮换方式",
                ));
            }
            tx.commit().await?;
            return Ok(operation.with_actions(identity.as_ref(), now));
        }
        let identity = identity.filter(|id| id.generation == expected).ok_or(
            DeviceRotationError::Conflict("活动证书代次已变化，请刷新后重试"),
        )?;
        if let Some(operation) = self.active_rotation(&mut tx, device).await? {
            if operation.is_pqc_migration()
                && operation.expected_generation == identity.generation
                && operation.old_fingerprint == identity.fingerprint
                && operation.deadline > now
            {
                if let Some(key) = key.as_deref() {
                    self.remember_rotation_request(&mut tx, device, key, &operation)
                        .await?;
                }
                tx.commit().await?;
                return Ok(operation.with_actions(Some(&identity), now));
            }
            return Err(DeviceRotationError::Conflict("设备已有进行中的证书轮换"));
        }
        let chain: String = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT chain FROM certificates WHERE device=? AND fingerprint=?",
            )))
            .bind(device)
            .bind(&identity.fingerprint)
            .fetch_one(connection)
            .await?
            .try_get_unchecked(0)?
        });
        if !pki::legacy_device_certificate(&chain)? {
            return Err(DeviceRotationError::Conflict(
                "仅旧版传统证书可以申请 PQC 迁移",
            ));
        }
        let registered = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT 1 FROM client_keys WHERE client_id=?"),
            ))
            .bind(device)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        if !registered {
            return Err(DeviceRotationError::Conflict("设备缺少用于迁移的登记记录"));
        }
        let operation = DeviceRotation {
            id: Uuid::new_v4().to_string(),
            status: "waiting_client".into(),
            source: DEVICE_KEY_SOURCE.into(),
            actor: owner.into(),
            expected_generation: identity.generation,
            target_generation: identity
                .generation
                .checked_add(1)
                .context("证书代次已达上限")?,
            old_fingerprint: identity.fingerprint,
            candidate_fingerprint: None,
            candidate_expires: None,
            created_at: now,
            updated_at: now,
            deadline: now + OPERATION_WINDOW,
            drain_until: None,
            error: None,
            can_cancel: true,
            can_retry: false,
        };
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "INSERT INTO device_rotation_operations ",
                "(id,device,status,source,actor,expected_generation,target_generation,old_fingerprint,created_at,updated_at,deadline) ",
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ))))
            .bind(&operation.id).bind(device).bind(&operation.status).bind(&operation.source).bind(&operation.actor)
            .bind(operation.expected_generation).bind(operation.target_generation).bind(&operation.old_fingerprint)
            .bind(now).bind(now).bind(operation.deadline).execute(connection).await?;
        });
        if let Some(key) = key.as_deref() {
            self.remember_rotation_request(&mut tx, device, key, &operation)
                .await?;
        }
        self.audit_rotation(
            &mut tx,
            device,
            operation.target_generation,
            "device_rotate",
            "pqc_migration_authorized",
        )
        .await?;
        tx.commit().await?;
        Ok(operation)
    }

    pub(super) async fn ensure_pqc_migration_uses_native(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<()> {
        let mqtt = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT 1 FROM client_mqtt_access WHERE client_id=?"),
            ))
            .bind(device)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        anyhow::ensure!(!mqtt, "MQTT 设备须通过管理台下载迁移证书");
        Ok(())
    }

    /// 由 ZIP 下载入口在持有同一设备锁时检查 MQTT 迁移授权。
    pub(crate) async fn pending_mqtt_pqc_migration(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        device: &str,
    ) -> Result<Option<DeviceRotation>> {
        let Some(operation) = self.active_rotation(tx, device).await? else {
            return Ok(None);
        };
        let identity = self.identity(tx, device).await?;
        if !identity
            .as_ref()
            .is_some_and(|id| operation.permits_pqc_migration(id, pki::now()))
        {
            return Ok(None);
        }
        let owned_mqtt = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT 1 FROM client_mqtt_access m JOIN client_owners o ON o.client_id=m.client_id ",
                "WHERE m.client_id=? AND o.owner=?",
            ))))
            .bind(device).bind(owner).fetch_optional(connection).await?.is_some()
        });
        if !owned_mqtt {
            return Ok(None);
        }
        self.ensure_device_usable(tx, device).await?;
        Ok(Some(operation))
    }

    /// 同一设备事务内提交候选，首次用新证书连接时沿用已有活动证书切换逻辑。
    pub(crate) async fn store_pqc_migration_candidate(
        &self,
        tx: &mut NativeTransaction,
        operation: &DeviceRotation,
        device: &str,
        fingerprint: &str,
        public_key_digest: &str,
        issued: &Issued,
    ) -> Result<()> {
        let now = pki::now();
        anyhow::ensure!(
            issued.expires > now && operation.deadline > now,
            "迁移授权或候选证书已到期"
        );
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO certificates (fingerprint,device,public_key_digest,chain,expires) VALUES (?,?,?,?,?)",
            )))
            .bind(fingerprint).bind(device).bind(public_key_digest).bind(&issued.chain).bind(issued.expires)
            .execute(&mut *connection).await?;
            // 授权用于领取。签发后允许设备在候选证书有效期内完成持钥确认。
            let changed = sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "UPDATE device_rotation_operations SET status='verifying',candidate_fingerprint=?,candidate_expires=?,updated_at=?,deadline=? ",
                "WHERE device=? AND id=? AND status='waiting_client' AND deadline>?",
            ))))
            .bind(fingerprint).bind(issued.expires).bind(now).bind(issued.expires).bind(device).bind(&operation.id).bind(now)
            .execute(connection).await?.rows_affected();
            anyhow::ensure!(changed == 1, "迁移授权已经变化");
        });
        self.audit_rotation(
            tx,
            device,
            operation.target_generation,
            "device_key_issue",
            "pqc_migration_certificate_issued",
        )
        .await
    }
}
