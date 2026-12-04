//! 运行态先签发候选证书，持新私钥重新连接后才切换代次。

use super::*;
use crate::Issued;
use anyhow::ensure;
use std::sync::Arc;

impl Database {
    /// 完成双向 TLS 并发送控制请求后，证明设备已持有候选私钥。
    pub async fn confirm_device_identity(
        &self,
        device: &str,
        certificate: &str,
    ) -> Result<(i64, Option<String>, i64)> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.ensure_device_usable(&mut tx, device).await?;
        let now = pki::now();
        let current = self.identity(&mut tx, device).await?;
        self.refresh_rotation(&mut tx, device, now).await?;
        if let Some(current) = current.as_ref().filter(|id| id.fingerprint == certificate) {
            ensure!(current.expires_at > now, "活动证书已过期");
            let issued_at = self
                .certificate_issued_at(&mut tx, device, certificate)
                .await?;
            tx.commit().await?;
            return Ok((current.generation, None, issued_at));
        }
        let op = self
            .active_rotation(&mut tx, device)
            .await?
            .context("控制证书不是当前代次")?;
        let expires = op.candidate_expires.context("候选证书不存在")?;
        ensure!(
            matches!(op.status.as_str(), "verifying" | "needs_attention")
                && op.candidate_fingerprint.as_deref() == Some(certificate)
                && op.expected_generation == current.as_ref().map_or(0, |id| id.generation)
                && (op.source != DEVICE_KEY_SOURCE || op.deadline > now)
                && expires > now,
            "候选证书已失效或代次不匹配"
        );
        let issued_at = self
            .certificate_issued_at(&mut tx, device, certificate)
            .await?;
        native_transaction!(&mut tx, connection, {
            if let Some(current) = &current {
                let changed = sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE device_identities SET generation=?,fingerprint=?,expires_at=? WHERE device=? AND generation=? AND fingerprint=?")))
                    .bind(op.target_generation).bind(certificate).bind(expires).bind(device)
                    .bind(current.generation).bind(&current.fingerprint).execute(connection).await?.rows_affected();
                ensure!(changed == 1, "活动证书代次已变化");
            } else {
                ensure!(
                    op.source == DEVICE_KEY_SOURCE,
                    "首次确认需要设备 key 签发的证书"
                );
                sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO device_identities (device,generation,fingerprint,expires_at) VALUES(?,?,?,?)")))
                    .bind(device).bind(op.target_generation).bind(certificate).bind(expires).execute(connection).await?;
            }
        });
        let drain_until = current
            .as_ref()
            .filter(|_| op.source != DEVICE_KEY_SOURCE)
            .map_or(now, |current| (now + DRAIN_SECONDS).min(current.expires_at));
        let status = if drain_until > now {
            "draining"
        } else {
            "succeeded"
        };
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE device_rotation_operations SET status=?,updated_at=?,drain_until=?,error=NULL WHERE id=?")))
            .bind(status).bind(now).bind(drain_until).bind(&op.id).execute(connection).await?;
        });
        self.audit_rotation(
            &mut tx,
            device,
            op.target_generation,
            "device_rotate",
            "certificate_active",
        )
        .await?;
        tx.commit().await?;
        let retired = current
            .filter(|_| op.source == DEVICE_KEY_SOURCE)
            .map(|identity| identity.fingerprint);
        Ok((op.target_generation, retired, issued_at))
    }

    /// 健康心跳只读，轮换到期、可领取或排空结束时再开启写事务。
    pub async fn requested_device_rotation(
        &self,
        device: &str,
        certificate: &str,
        issued_at: i64,
    ) -> Result<Option<Uuid>> {
        let now = pki::now();
        let (fingerprint, expires, policy, legacy, requested) = native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "SELECT i.fingerprint,i.expires_at,p.enabled,p.renew_before_seconds,p.version,d.rotate,\
             COALESCE((SELECT o.updated_at FROM device_rotation_operations o WHERE o.device=i.device \
             AND o.status IN ('waiting_client','verifying','draining','needs_attention') \
             AND (o.status<>'draining' OR o.drain_until<=?) LIMIT 1),0) \
             FROM device_identities i JOIN clients d ON d.id=i.device LEFT JOIN device_rotation_policies p ON p.device=i.device \
             WHERE i.device=? AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=i.device)",
            ))).bind(now).bind(device).fetch_one(pool).await?;
            let policy = match row.try_get::<Option<i64>, _>(4)? {
                Some(version) => DeviceRotationPolicy {
                    enabled: row.try_get(2)?,
                    renew_before_seconds: row.try_get(3)?,
                    version,
                    interval_seconds: None,
                },
                None => DeviceRotationPolicy::default(),
            };
            (
                row.try_get_unchecked::<String, _>(0)?,
                row.try_get::<i64, _>(1)?,
                policy,
                row.try_get::<i64, _>(5)?,
                row.try_get::<i64, _>(6)?,
            )
        });
        ensure!(
            fingerprint == certificate && expires > now,
            "控制证书已退出活动代次"
        );
        if requested == 0
            && legacy == 0
            && (policy.enabled == 0 || now < policy.next_at(issued_at, expires))
        {
            return Ok(None);
        }
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.ensure_device_usable(&mut tx, device).await?;
        let now = pki::now();
        let identity = self
            .identity(&mut tx, device)
            .await?
            .context("设备没有活动证书")?;
        ensure!(
            identity.fingerprint == certificate && identity.expires_at > now,
            "控制证书已退出活动代次"
        );
        self.refresh_rotation(&mut tx, device, now).await?;
        let active = self.active_rotation(&mut tx, device).await?;
        let policy = self.policy(&mut tx, device).await?;
        let legacy = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("UPDATE clients SET rotate=0 WHERE id=? AND rotate=1"),
            ))
            .bind(device)
            .execute(connection)
            .await?
            .rows_affected()
        }) == 1;
        let active = match active {
            None if legacy => {
                let owner: String = native_transaction!(&mut tx, connection, {
                    sqlx::query(sqlx::AssertSqlSafe(
                        self.sql("SELECT owner FROM client_owners WHERE client_id=?"),
                    ))
                    .bind(device)
                    .fetch_one(connection)
                    .await?
                    .try_get_unchecked(0)?
                });
                Some(
                    self.new_rotation(&mut tx, device, &identity, Some(&owner), now)
                        .await?,
                )
            }
            None if policy.enabled != 0
                && now >= policy.next_at(issued_at, identity.expires_at) =>
            {
                Some(
                    self.new_rotation(&mut tx, device, &identity, None, now)
                        .await?,
                )
            }
            value => value,
        };
        tx.commit().await?;
        active
            .filter(|op| {
                matches!(
                    op.status.as_str(),
                    "waiting_client" | "verifying" | "needs_attention"
                ) && op.source != DEVICE_KEY_SOURCE
                    && op.expected_generation == identity.generation
            })
            .map(|op| Uuid::parse_str(&op.id).map_err(Into::into))
            .transpose()
    }

    /// 签名在事务外完成，提交前再次校验设备、操作、代次与有效期。
    pub async fn issue_device_rotation(
        &self,
        issuer: &Arc<pki::Issuer>,
        device: &str,
        old: &str,
        operation_id: Option<Uuid>,
        csr: String,
    ) -> Result<Issued> {
        ensure!(
            csr.len() <= tunnel_protocol::device_key::MAX_CSR_BYTES,
            "证书申请过大"
        );
        let (hash, request) = tokio::task::spawn_blocking(move || {
            let request = pki::DeviceCsr::parse(&csr)?;
            Ok::<_, anyhow::Error>((request.public_key_digest(), request))
        })
        .await??;
        let old_chain: String = native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT chain FROM certificates WHERE device=? AND fingerprint=? AND expires>?",
            )))
            .bind(device)
            .bind(old)
            .bind(pki::now())
            .fetch_one(pool)
            .await?
            .try_get_unchecked("chain")?
        });
        let op = {
            let mut tx = self.begin_native_write().await?;
            self.lock_device(&mut tx, device).await?;
            let op = self
                .validate_renewal(&mut tx, device, old, operation_id)
                .await?;
            let previous = self
                .get_rotation_certificate(&mut tx, &op, device, &hash)
                .await?;
            tx.commit().await?;
            if let Some(previous) = previous {
                return Ok(previous);
            }
            op
        };
        let device_name = device.to_owned();
        let issuer = issuer.clone();
        let pki::IssuedDevice {
            chain,
            expires_at: expires,
            fingerprint,
        } = tokio::task::spawn_blocking(move || {
            issuer.renew_device(&device_name, request, &old_chain)
        })
        .await??;
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        let latest = self
            .validate_renewal(&mut tx, device, old, Some(Uuid::parse_str(&op.id)?))
            .await?;
        if let Some(previous) = self
            .get_rotation_certificate(&mut tx, &latest, device, &hash)
            .await?
        {
            tx.commit().await?;
            return Ok(previous);
        }
        let now = pki::now();
        ensure!(
            latest.status == "waiting_client" && latest.deadline > now && expires > now,
            "证书轮换超时"
        );
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "INSERT INTO certificates (fingerprint,device,public_key_digest,chain,expires) VALUES (?,?,?,?,?)",
        )))
        .bind(&fingerprint)
        .bind(device)
        .bind(&hash)
        .bind(&chain)
        .bind(expires)
        .execute(connection)
        .await?;
        });
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE device_rotation_operations SET status='verifying',candidate_fingerprint=?,candidate_expires=?,updated_at=? WHERE id=? AND status='waiting_client'")))
            .bind(fingerprint).bind(expires).bind(now).bind(&latest.id).execute(connection).await?;
        });
        self.audit_rotation(
            &mut tx,
            device,
            latest.target_generation,
            "device_rotate",
            "certificate_issued",
        )
        .await?;
        tx.commit().await?;
        Ok(Issued { chain, expires })
    }

    async fn validate_renewal(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        old: &str,
        operation_id: Option<Uuid>,
    ) -> Result<DeviceRotation> {
        self.ensure_device_usable(tx, device).await?;
        let now = pki::now();
        self.refresh_rotation(tx, device, now).await?;
        let identity = self
            .identity(tx, device)
            .await?
            .context("设备没有活动证书")?;
        ensure!(
            identity.fingerprint == old && identity.expires_at > now,
            "当前证书不能续期"
        );
        let op = self
            .active_rotation(tx, device)
            .await?
            .context("设备没有可领取的轮换操作")?;
        ensure!(
            op.old_fingerprint == old && op.expected_generation == identity.generation,
            "轮换代次不匹配"
        );
        ensure!(
            op.source != DEVICE_KEY_SOURCE,
            "设备 key 签发的证书等待确认"
        );
        ensure!(
            operation_id.is_none_or(|id| op.id == id.to_string()),
            "轮换操作已经更新或取消"
        );
        Ok(op)
    }

    async fn get_rotation_certificate(
        &self,
        tx: &mut NativeTransaction,
        op: &DeviceRotation,
        device: &str,
        hash: &str,
    ) -> Result<Option<Issued>> {
        let Some(candidate) = &op.candidate_fingerprint else {
            return Ok(None);
        };
        let previous = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql("SELECT chain,expires FROM certificates WHERE device=? AND fingerprint=? AND public_key_digest=? AND expires>?")))
            .bind(device).bind(candidate).bind(hash).bind(pki::now()).fetch_optional(connection).await?
        });
        ensure!(previous.is_some(), "该轮换已绑定其他申请密钥");
        Ok(previous)
    }
}
