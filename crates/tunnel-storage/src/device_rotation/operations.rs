//! 管理 API 和自动心跳共用同一个设备轮换操作。

use super::*;
use anyhow::ensure;

/// 对已保存的设备轮换发起取消或重试
#[derive(Clone, Copy)]
pub enum RotationAction {
    Cancel,
    Retry,
}

impl Database {
    /// 只返回所属账号有权读取的单条设备轮换及当前可用动作。
    pub async fn device_rotation_operation(
        &self,
        owner: &str,
        device: &str,
        operation: &str,
    ) -> Mutation<(DeviceRotation, Option<i64>)> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.owner_matches(&mut tx, owner, device).await?;
        self.ensure_native_rotation(&mut tx, device).await?;
        let now = pki::now();
        self.refresh_rotation(&mut tx, device, now).await?;
        let identity = self.identity(&mut tx, device).await?;
        let revocation = self.device_revocation(&mut tx, device).await?;
        let operation = self
            .rotation_by_id(&mut tx, device, operation)
            .await?
            .ok_or(DeviceRotationError::Missing)?;
        tx.commit().await?;
        let identity = identity.as_ref().filter(|_| revocation.is_none());
        Ok((
            operation.with_actions(identity, now),
            identity.map(|id| id.generation),
        ))
    }

    /// 查询当前设备的证书、策略与最近 50 次轮换。
    pub async fn device_rotation(&self, owner: &str, device: &str) -> Mutation<DeviceRotationView> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.owner_matches(&mut tx, owner, device).await?;
        self.ensure_native_rotation(&mut tx, device).await?;
        let now = pki::now();
        self.refresh_rotation(&mut tx, device, now).await?;
        let identity = self.identity(&mut tx, device).await?;
        let revocation = self.device_revocation(&mut tx, device).await?;
        let policy = self.policy(&mut tx, device).await?;
        let next_at = match identity.as_ref() {
            Some(id) if policy.enabled != 0 && revocation.is_none() && id.expires_at > now => {
                let issued_at = if policy.interval_seconds.is_some() {
                    self.certificate_issued_at(&mut tx, device, &id.fingerprint)
                        .await?
                } else {
                    0
                };
                Some(policy.next_at(issued_at, id.expires_at))
            }
            _ => None,
        };
        let operations = native_transaction!(&mut tx, connection, {
            sqlx::query_as::<_, DeviceRotation>(sqlx::AssertSqlSafe(self.sql(
            "SELECT * FROM device_rotation_operations WHERE device=? ORDER BY created_at DESC,updated_at DESC,id DESC LIMIT 50",
        ))).bind(device).fetch_all(connection).await?
        });
        tx.commit().await?;
        Ok(DeviceRotationView {
            generation: identity.as_ref().map_or(0, |id| id.generation),
            fingerprint: identity.as_ref().map(|id| id.fingerprint.clone()),
            expires_at: identity.as_ref().map(|id| id.expires_at),
            next_at,
            policy,
            operations: operations
                .into_iter()
                .map(|op| op.with_actions(identity.as_ref().filter(|_| revocation.is_none()), now))
                .collect(),
            revocation,
        })
    }

    /// 以客户端看到的策略版本为条件提交修改。
    pub async fn update_device_rotation_policy(
        &self,
        owner: &str,
        device: &str,
        enabled: bool,
        renew_before_seconds: i64,
        expected: i64,
    ) -> Mutation<DeviceRotationPolicy> {
        if !(3600..=82_800).contains(&renew_before_seconds) {
            return Err(DeviceRotationError::Conflict(
                "提前时间应在 1 至 23 小时之间",
            ));
        }
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.owner_matches(&mut tx, owner, device).await?;
        self.ensure_manageable(&mut tx, device).await?;
        let previous = self.policy(&mut tx, device).await?;
        if expected != previous.version {
            return Err(DeviceRotationError::Conflict("策略已经更新，请刷新后重试"));
        }
        let enabled = i64::from(enabled);
        let version = expected + 1;
        if expected == 0 {
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO device_rotation_policies (enabled,renew_before_seconds,version,device) VALUES(?,?,?,?)")))
                .bind(enabled).bind(renew_before_seconds).bind(version).bind(device).execute(connection).await?;
            });
        } else {
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE device_rotation_policies SET enabled=?,renew_before_seconds=?,version=? WHERE device=? AND version=?")))
                .bind(enabled).bind(renew_before_seconds).bind(version).bind(device).bind(expected).execute(connection).await?;
            });
        }
        if enabled == 0 {
            let now = pki::now();
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE device_rotation_operations SET status='cancelled',updated_at=?,error='自动轮换策略已关闭' WHERE device=? AND source='automatic' AND status='waiting_client'")))
                .bind(now).bind(device).execute(connection).await?;
            });
        }
        self.audit_rotation(&mut tx, device, version, "device_rotate_policy", "saved")
            .await?;
        tx.commit().await?;
        Ok(DeviceRotationPolicy {
            enabled,
            renew_before_seconds,
            version,
            interval_seconds: None,
        })
    }

    /// 为当前设备代次触发人工轮换，幂等键在该设备范围内有效。
    pub async fn start_device_rotation(
        &self,
        owner: &str,
        device: &str,
        expected: Option<i64>,
        key: Option<Uuid>,
    ) -> Mutation<DeviceRotation> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.owner_matches(&mut tx, owner, device).await?;
        self.ensure_manageable(&mut tx, device).await?;
        let now = pki::now();
        self.refresh_rotation(&mut tx, device, now).await?;
        let identity = self.identity(&mut tx, device).await?;
        let key = key.map(|key| key.to_string());
        if let Some(key) = &key
            && let Some(existing) = self.rotation_for_request(&mut tx, device, key).await?
        {
            if expected.is_some_and(|expected| existing.expected_generation != expected)
                || existing.source == DEVICE_KEY_SOURCE
            {
                return Err(DeviceRotationError::Conflict(
                    "相同幂等键绑定了其他证书代次或轮换方式",
                ));
            }
            tx.commit().await?;
            return Ok(existing.with_actions(identity.as_ref(), now));
        }
        let identity =
            identity
                .filter(|id| id.expires_at > now)
                .ok_or(DeviceRotationError::Conflict(
                    "设备尚未注册或证书过期，需要重新注册",
                ))?;
        if expected.is_some_and(|expected| identity.generation != expected) {
            return Err(DeviceRotationError::Conflict(
                "活动证书代次已变化，请刷新后重试",
            ));
        }
        let op = match self.active_rotation(&mut tx, device).await? {
            Some(op) if op.source == DEVICE_KEY_SOURCE => {
                return Err(DeviceRotationError::Conflict("设备 key 签发的证书等待确认"));
            }
            Some(op) if op.expected_generation == identity.generation => op,
            Some(_) => return Err(DeviceRotationError::Conflict("上一代连接仍在排空")),
            None => {
                self.new_rotation(&mut tx, device, &identity, Some(owner), now)
                    .await?
            }
        };
        if let Some(key) = key {
            self.remember_rotation_request(&mut tx, device, &key, &op)
                .await?;
        }
        tx.commit().await?;
        Ok(op.with_actions(Some(&identity), now))
    }

    /// 只能取消尚未签发的操作。重试保留原操作审计并创建新编号。
    pub async fn device_rotation_action(
        &self,
        owner: &str,
        device: &str,
        operation: &str,
        action: RotationAction,
    ) -> Mutation<DeviceRotation> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        self.owner_matches(&mut tx, owner, device).await?;
        self.ensure_manageable(&mut tx, device).await?;
        let now = pki::now();
        self.refresh_rotation(&mut tx, device, now).await?;
        let identity = self.identity(&mut tx, device).await?;
        let mut op = self
            .rotation_by_id(&mut tx, device, operation)
            .await?
            .ok_or(DeviceRotationError::Missing)?
            .with_actions(identity.as_ref(), now);
        match action {
            RotationAction::Cancel if op.can_cancel => {
                native_transaction!(&mut tx, connection, {
                    sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE device_rotation_operations SET status='cancelled',updated_at=? WHERE id=? AND status='waiting_client'")))
                    .bind(now).bind(&op.id).execute(connection).await?;
                });
                op.status = "cancelled".to_owned();
                op.updated_at = now;
                self.audit_rotation(
                    &mut tx,
                    device,
                    op.target_generation,
                    "device_rotate",
                    "cancelled",
                )
                .await?;
            }
            RotationAction::Cancel if op.status == "cancelled" => {}
            RotationAction::Cancel => {
                return Err(DeviceRotationError::Conflict("当前阶段不能取消轮换"));
            }
            RotationAction::Retry if op.can_retry => {
                let id = identity.as_ref().context("设备缺少活动证书")?;
                op = match self.active_rotation(&mut tx, device).await? {
                    Some(active) if active.source == DEVICE_KEY_SOURCE => {
                        return Err(DeviceRotationError::Conflict("设备 key 签发的证书等待确认"));
                    }
                    Some(active) if active.expected_generation == id.generation => active,
                    Some(_) => return Err(DeviceRotationError::Conflict("上一代连接仍在排空")),
                    None => {
                        self.new_rotation(&mut tx, device, id, Some(owner), now)
                            .await?
                    }
                };
            }
            RotationAction::Retry => {
                return Err(DeviceRotationError::Conflict("当前阶段或证书代次不能重试"));
            }
        }
        tx.commit().await?;
        Ok(op.with_actions(identity.as_ref(), now))
    }

    /// 在当前事务内读取设备对应的轮换操作
    pub(super) async fn rotation_by_id(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        id: &str,
    ) -> Result<Option<DeviceRotation>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM device_rotation_operations WHERE device=? AND id=?",
            )))
            .bind(device)
            .bind(id)
            .fetch_optional(connection)
            .await?
        }))
    }

    /// 按请求编号查找已登记操作，用于相同管理请求重入
    pub(super) async fn rotation_for_request(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        key: &str,
    ) -> Result<Option<DeviceRotation>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT o.* FROM device_rotation_requests r JOIN device_rotation_operations o ON o.id=r.operation_id ",
                "WHERE r.device=? AND r.request_key=?",
            ))))
            .bind(device).bind(key).fetch_optional(connection).await?
        }))
    }

    /// 在轮换事务中登记请求编号与操作的关联
    pub(super) async fn remember_rotation_request(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        key: &str,
        operation: &DeviceRotation,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO device_rotation_requests (device,request_key,operation_id,expected_generation) VALUES (?,?,?,?)",
            )))
            .bind(device).bind(key).bind(&operation.id).bind(operation.expected_generation).execute(connection).await?;
        });
        Ok(())
    }

    /// 在校验当前身份状态后登记新的候选轮换操作
    pub(super) async fn new_rotation(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        identity: &Identity,
        actor: Option<&str>,
        now: i64,
    ) -> Result<DeviceRotation> {
        ensure!(identity.expires_at > now, "活动证书已过期");
        let operation = DeviceRotation {
            id: Uuid::new_v4().to_string(),
            status: "waiting_client".to_owned(),
            source: if actor.is_some() {
                "manual"
            } else {
                "automatic"
            }
            .to_owned(),
            actor: actor.unwrap_or_default().to_owned(),
            expected_generation: identity.generation,
            target_generation: identity
                .generation
                .checked_add(1)
                .context("证书代次已达上限")?,
            old_fingerprint: identity.fingerprint.clone(),
            candidate_fingerprint: None,
            candidate_expires: None,
            created_at: now,
            updated_at: now,
            deadline: (now + OPERATION_WINDOW).min(identity.expires_at),
            drain_until: None,
            error: None,
            can_cancel: true,
            can_retry: false,
        };
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO device_rotation_operations (id,device,status,source,actor,expected_generation,target_generation,old_fingerprint,created_at,updated_at,deadline) VALUES (?,?,?,?,?,?,?,?,?,?,?)")))
            .bind(&operation.id).bind(device).bind(&operation.status).bind(&operation.source).bind(&operation.actor)
            .bind(operation.expected_generation).bind(operation.target_generation).bind(&operation.old_fingerprint)
            .bind(now).bind(now).bind(operation.deadline).execute(connection).await?;
        });
        self.audit_rotation(
            tx,
            device,
            operation.target_generation,
            "device_rotate",
            &operation.source,
        )
        .await?;
        Ok(operation)
    }
}
