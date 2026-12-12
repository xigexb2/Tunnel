//! 原子删除设备注册信息，保留既有审计和流量历史。

use anyhow::Result;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    Database, Mapping,
    accounts::ACCESS_AUDIT,
    repository::{NativeTransaction, native_transaction},
};

/// 设备删除结果，仍被配置引用时返回可供管理面显示的原因
#[derive(Debug, PartialEq, Eq)]
pub enum DeviceDeletion {
    Deleted,
    Missing,
    Referenced(&'static str),
}

const MAPPING: &str = "请先移除使用该设备的穿透映射";
const VISITOR: &str = "请先从穿透映射中移除该客户端的访问授权";
const PUBLIC: &str = "请先从公网路由中移除该设备";

const REFERENCES: &[(&str, &str)] = &[
    (
        "SELECT 1 FROM account_routes WHERE provider=? LIMIT 1",
        MAPPING,
    ),
    (
        "SELECT 1 FROM account_route_ownership WHERE provider=? LIMIT 1",
        MAPPING,
    ),
    (
        "SELECT 1 FROM native_routes WHERE provider=? LIMIT 1",
        MAPPING,
    ),
    (
        "SELECT 1 FROM native_route_backends WHERE provider=? LIMIT 1",
        MAPPING,
    ),
    (
        "SELECT 1 FROM visitor_access WHERE visitor=? LIMIT 1",
        VISITOR,
    ),
    (
        "SELECT 1 FROM public_routes WHERE provider=? LIMIT 1",
        PUBLIC,
    ),
];

const REMOVE: &[&str] = &[
    "DELETE FROM private_access_grants WHERE visitor=?",
    "DELETE FROM visitor_config_head WHERE visitor=?",
    "DELETE FROM mapping_device_assignments WHERE device=?",
    "DELETE FROM device_rotation_requests WHERE device=?",
    "DELETE FROM device_rotation_operations WHERE device=?",
    "DELETE FROM device_rotation_policies WHERE device=?",
    "DELETE FROM device_revocations WHERE device=?",
    "DELETE FROM device_access_state WHERE device=?",
    "DELETE FROM device_runtime_extensions WHERE device=?",
    "DELETE FROM device_identities WHERE device=?",
    "DELETE FROM client_keys WHERE client_id=?",
    "DELETE FROM certificates WHERE device=?",
    "DELETE FROM client_owners WHERE client_id=?",
    "DELETE FROM clients WHERE id=?",
];

impl Database {
    /// 按账号归属删除设备，与同账号的公网配置及同设备的证书签发串行。
    pub async fn delete_device(
        &self,
        owner: &str,
        actor: &str,
        device: Uuid,
    ) -> Result<DeviceDeletion> {
        let device = device.to_string();
        let mut tx = self.begin_native_security_write(owner).await?;
        self.lock_device(&mut tx, &device).await?;
        let found = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT 1 FROM client_owners WHERE client_id=? AND owner=?"),
            ))
            .bind(&device)
            .bind(owner)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        if !found {
            return Ok(DeviceDeletion::Missing);
        }
        if let Some(message) = self.device_reference(&mut tx, owner, &device).await? {
            return Ok(DeviceDeletion::Referenced(message));
        }
        self.delete_frp_certificate_in(&mut tx, &device).await?;
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM runtime_state WHERE namespace=? AND state_key=?"),
            ))
            .bind(crate::device_key::client_type::NAMESPACE.as_bytes())
            .bind(device.as_bytes())
            .execute(&mut *connection)
            .await?;
            for statement in REMOVE {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(statement)))
                    .bind(&device)
                    .execute(&mut *connection)
                    .await?;
            }
            sqlx::query(sqlx::AssertSqlSafe(self.sql(ACCESS_AUDIT)))
                .bind(tunnel_pki::now() * 1000)
                .bind(Uuid::new_v4().to_string())
                .bind(actor)
                .bind(&device)
                .bind("device_deleted")
                .execute(connection)
                .await?;
        });
        tx.commit().await?;
        Ok(DeviceDeletion::Deleted)
    }

    async fn device_reference(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        device: &str,
    ) -> Result<Option<&'static str>> {
        for &(statement, message) in REFERENCES {
            let found = native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(statement)))
                    .bind(device)
                    .fetch_optional(connection)
                    .await?
                    .is_some()
            });
            if found {
                return Ok(Some(message));
            }
        }
        let alert = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT 1 FROM notification_rules WHERE owner=? AND resource=? \
                 AND event_type IN ('device_offline','certificate_expiry') LIMIT 1",
            )))
            .bind(owner)
            .bind(device)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        if alert {
            return Ok(Some("请先调整关联该设备的告警规则"));
        }

        // UUID 只含固定字符，先筛选包含该值的配置，再按结构核对设备引用
        let pattern = format!("%\"{device}\"%");
        let public: Vec<String> = native_transaction!(tx, connection, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT settings FROM public_routes WHERE owner=? AND settings LIKE ?"),
            ))
            .bind(owner)
            .bind(&pattern)
            .fetch_all(connection)
            .await?;
            rows.iter()
                .map(|row| row.try_get_unchecked(0))
                .collect::<sqlx::Result<_>>()?
        });
        for settings in public {
            let config = crate::public_ingress::decode_route_settings(&settings)?;
            if config.members().any(|(provider, _)| provider == device) {
                return Ok(Some(PUBLIC));
            }
        }

        let pending: Vec<String> = native_transaction!(tx, connection, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT desired FROM mapping_config_changes WHERE owner=? AND phase IN ('pending','committed') \
                 AND desired LIKE ?",
            )))
            .bind(owner)
            .bind(&pattern)
            .fetch_all(connection)
            .await?;
            rows.iter()
                .map(|row| row.try_get_unchecked(0))
                .collect::<sqlx::Result<_>>()?
        });
        for desired in pending {
            let config: Mapping = serde_json::from_str(&desired)?;
            if config.provider == device {
                return Ok(Some("请先处理引用该设备的待应用映射"));
            }
        }
        Ok(None)
    }
}
