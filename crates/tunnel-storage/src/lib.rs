#![forbid(unsafe_code)]

//! 存储接口统一领域操作，驱动与 SQL 方言由各数据库适配层负责

mod accounts;
mod bandwidth;
pub mod configuration_history;
pub mod device_extensions;
pub mod device_logs;
pub mod device_rotation;
mod enrollment;
pub mod gateway_rotation;
pub mod history;
mod managed_bootstrap;
mod mappings;
pub use gateway_rotation::material as material_rotation;
mod native_backends;
pub mod notifications;
mod private_access;
pub mod projects;
pub use private_access::grants::{GrantTarget, PrivateGrant, PrivateGrantInput};
pub mod protocol_catalog;
mod public_ingress;
pub use private_access::authorize_private;
mod resources;
mod row;
pub use mappings::lifecycle::{ChangePhase, MappingAssignment, MappingChange};
pub use mappings::route_quota::{QuotaDirection, RouteQuotaRow};
mod schema;
pub mod ssh_grants;
mod upgrade;
mod visitor_operations;
pub use accounts::{AccessChange, Account, AccountAccessUpdate, DeviceAccess, DeviceAccessUpdate};
pub use device_rotation::{DeviceRotationError, RotationAction};
pub use enrollment::{Issued, authorize, authorize_control, enroll_device, invite};
pub use native_backends::{NativeBackend, normalize_native_health, validate_native_backends};
pub use public_ingress::{
    MAX_PUBLIC_BACKENDS, PublicBackend, PublicDomain, PublicHealthCheck, PublicHealthKind,
    PublicKind, PublicRoute, PublicRouteChange, PublicRouteConfig, normalize_public_domain,
    normalize_public_host,
};
pub use resources::{
    AccessAction, AccessPolicy, BindingChange, PortAvailability, PortGroup, PortGroupInput,
    PortPoolEntry, PortScope, SecurityChange, SecurityGroup, SecurityGroupImpact,
    SecurityGroupInput, SecurityProtocol, SecurityRule,
};
pub use upgrade::gateway::{GATEWAY_LEASE_DURATION, GatewayElection, GatewayLease};
pub use upgrade::maintenance;
pub use upgrade::transfer;
pub use visitor_operations::{
    VisitorAccess, VisitorConfigOperation, VisitorConfigWrite, VisitorDispatchOutcome, VisitorInput,
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{Any, AnyPool, FromRow, Row, Transaction, any::AnyRow};
use std::borrow::Cow;
use tunnel_pki as pki;
use tunnel_protocol as protocol;

#[derive(Clone, Copy)]
pub enum Backend {
    Sqlite,
    Postgres,
    Mysql,
}

pub struct Database {
    pool: AnyPool,
    sqlite_read_pool: Option<AnyPool>,
    backend: Backend,
    _sqlite_runtime_lock: Option<std::fs::File>,
}

impl Database {
    /// 分页、报表等纯读取使用 SQLite 的只读池，避免占用唯一写连接。
    fn read_pool(&self) -> &AnyPool {
        self.sqlite_read_pool.as_ref().unwrap_or(&self.pool)
    }

    /// SQLite 读后写的短事务先占用写入权，避免读快照升级为写事务时发生冲突。
    async fn begin_write(&self) -> sqlx::Result<Transaction<'static, Any>> {
        if matches!(self.backend, Backend::Sqlite) {
            self.pool.begin_with("BEGIN IMMEDIATE").await
        } else {
            self.pool.begin().await
        }
    }

    fn sql(&self, query: &'static str) -> Cow<'static, str> {
        let query = if matches!(self.backend, Backend::Mysql)
            && query.contains("ON CONFLICT(device,csr)")
        {
            return Cow::Owned(query.replace(
                "ON CONFLICT(device,csr) DO NOTHING",
                "ON DUPLICATE KEY UPDATE csr=VALUES(csr)",
            ));
        } else {
            query
        };
        self.adapt_sql(query)
    }

    fn adapt_sql<'a>(&self, query: &'a str) -> Cow<'a, str> {
        if !matches!(self.backend, Backend::Postgres) || !query.contains('?') {
            return Cow::Borrowed(query);
        }
        let mut translated = String::with_capacity(query.len() + 16);
        for (index, piece) in query.split('?').enumerate() {
            if index != 0 {
                translated.push('$');
                translated.push_str(&index.to_string());
            }
            translated.push_str(piece);
        }
        Cow::Owned(translated)
    }

    pub async fn init_password(&self, password: &str) -> Result<()> {
        self.create_account("admin", "admin", password, false).await
    }

    pub async fn devices(&self, owner: &str) -> Result<Vec<Device>> {
        Ok(
            sqlx::query_as(&self.sql("SELECT d.id,d.label,d.role,COALESCE(NULLIF(d.rotate,0),(SELECT r.updated_at FROM device_rotation_operations r WHERE r.device=d.id AND r.status IN ('waiting_client','verifying','needs_attention') LIMIT 1),0) AS rotate FROM devices d JOIN device_owners o ON o.device=d.id WHERE o.owner=? ORDER BY d.label,d.id LIMIT 500"))
                .bind(owner)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn mappings(&self, owner: &str) -> Result<Vec<Mapping>> {
        Ok(sqlx::query_as(&self.adapt_sql(&format!(
            "{} WHERE r.owner=? ORDER BY r.path LIMIT 500",
            mappings::relay_protocol::ACCOUNT_SELECT
        )))
        .bind(owner)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn find_mapping(
        &self,
        path: &str,
        visitor: &str,
        kind: &str,
        now: i64,
    ) -> Result<Option<(Mapping, String, Option<i64>)>> {
        let row = sqlx::query(&self.sql(
            "SELECT r.*,g.expires_at AS grant_expiry,COALESCE(t.protocol,'') AS relay_protocol, \
                    COALESCE(c.enabled,-1) AS relay_compression, COALESCE(m.applied_revision,0) AS runtime_revision \
             FROM device_owners o \
             INNER JOIN account_routes r ON r.owner=o.owner \
             LEFT JOIN account_route_relay_protocols t ON t.owner=r.owner AND t.path=r.path \
             LEFT JOIN account_route_relay_compression c ON c.owner=r.owner AND c.path=r.path \
             LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path \
             LEFT JOIN visitor_access a ON a.owner=r.owner AND a.path=r.path AND a.visitor=o.device \
             LEFT JOIN private_access_grants g ON g.owner=r.owner AND g.path=r.path AND g.visitor=o.device \
                 AND r.kind IN ('stcp','sudp','xtcp') \
             WHERE o.device=? AND r.path=? AND r.kind=? AND r.enabled=1 \
               AND COALESCE(a.enabled,1)=1 AND ( \
                   (g.visitor IS NULL AND (r.visitor=o.device OR a.additional=1)) OR \
                   (g.revoked=0 AND g.starts_at<=? AND g.expires_at>?))",
        ))
        .bind(visitor)
        .bind(path)
        .bind(kind)
        .bind(now)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok((
                Mapping::from_row(&row)?,
                row.try_get("owner")?,
                row.try_get("grant_expiry")?,
            ))
        })
        .transpose()
    }

    pub async fn toggle_mapping(&self, owner: &str, path: &str, enabled: bool) -> Result<bool> {
        let Some(mut mapping) = self.account_mapping(owner, path).await? else {
            return Ok(false);
        };
        if mapping.enabled == enabled {
            return Ok(true);
        }
        mapping.enabled = enabled;
        let mut tx = self.pool.begin().await?;
        let result =
            sqlx::query(&self.sql("UPDATE account_routes SET enabled=? WHERE owner=? AND path=?"))
                .bind(i64::from(enabled))
                .bind(owner)
                .bind(path)
                .execute(&mut *tx)
                .await?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }
        self.record_mapping_write(
            &mut tx,
            owner,
            &mapping,
            if enabled { "enable" } else { "disable" },
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}

impl FromRow<'_, AnyRow> for Mapping {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            path: row.try_get("path")?,
            label: row::utf8(row, "label")?,
            kind: row::utf8(row, "kind")?,
            provider: row.try_get("provider")?,
            visitor: Some(row.try_get("visitor")?),
            port: None,
            udp_policy: None,
            proxy_protocol: None,
            relay_protocol: mappings::relay_protocol::decode(row)?,
            relay_compression: mappings::relay_compression::decode(row)?,
            applied_revision: Some(row.try_get("runtime_revision")?),
            target: row::utf8(row, "target")?,
            enabled: row.try_get::<i64, _>("enabled")? != 0,
        })
    }
}

#[derive(Serialize, Clone)]
pub struct Device {
    pub id: String,
    pub label: String,
    pub role: String,
    pub rotate: i64,
}

impl FromRow<'_, AnyRow> for Device {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            label: row::utf8(row, "label")?,
            role: row.try_get("role")?,
            rotate: row.try_get("rotate")?,
        })
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub path: String,
    pub label: String,
    pub kind: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visitor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_policy: Option<UdpPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<protocol::proxy_protocol::Version>,
    #[serde(default)]
    pub relay_protocol: Option<protocol::relay_protocol::RelayProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_compression: Option<bool>,
    #[serde(skip)]
    pub applied_revision: Option<i64>,
    pub target: String,
    pub enabled: bool,
}

impl PartialEq for Mapping {
    fn eq(&self, other: &Self) -> bool {
        // 工作代次只随运行快照走，业务字段比较仍面向实际配置内容。
        self.path == other.path
            && self.label == other.label
            && self.kind == other.kind
            && self.provider == other.provider
            && self.visitor == other.visitor
            && self.port == other.port
            && self.udp_policy == other.udp_policy
            && self.proxy_protocol == other.proxy_protocol
            && self.relay_protocol == other.relay_protocol
            && self.relay_compression == other.relay_compression
            && self.target == other.target
            && self.enabled == other.enabled
    }
}

impl Eq for Mapping {}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UdpPolicy {
    pub responses: u16,
    pub timeout_ms: u32,
}

pub async fn create_mapping(db: &Database, owner: &str, row: &Mapping) -> Result<Option<String>> {
    validate_mapping(row)?;
    let mut tx = db.pool.begin().await?;
    let secret = db.insert_mapping(&mut tx, owner, row).await?;
    db.record_mapping_write(&mut tx, owner, row, "create")
        .await?;
    tx.commit().await?;
    Ok(secret)
}

impl Database {
    async fn insert_mapping(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        owner: &str,
        row: &Mapping,
    ) -> Result<Option<String>> {
        let result = sqlx::query(&self.sql("INSERT INTO account_routes(owner,path,label,kind,provider,visitor,target,enabled) SELECT ?,?,?,?,?,?,?,? FROM devices d JOIN device_owners o ON o.device=d.id WHERE d.id=? AND d.role='provider' AND o.owner=? AND EXISTS(SELECT 1 FROM devices v JOIN device_owners vo ON vo.device=v.id WHERE v.id=? AND v.role='visitor' AND vo.owner=?)"))
        .bind(owner).bind(&row.path).bind(&row.label).bind(&row.kind).bind(&row.provider).bind(&row.visitor)
        .bind(&row.target).bind(i64::from(row.enabled)).bind(&row.provider).bind(owner)
        .bind(&row.visitor).bind(owner).execute(&mut **tx).await?;
        ensure!(result.rows_affected() == 1, "设备不存在或角色不匹配");
        self.store_relay_protocol(tx, owner, row).await?;
        let secret = if protocol::PrivateKind::from_name(&row.kind).is_some() {
            Some(self.insert_private_access(tx, owner, &row.path).await?)
        } else {
            None
        };
        Ok(secret)
    }
}

pub fn validate_mapping(row: &Mapping) -> Result<()> {
    protocol::validate_path(&row.path)?;
    protocol::validate_target(row.target.parse()?)?;
    ensure!(
        (matches!(row.kind.as_str(), "tcp" | "udp")
            || protocol::PrivateKind::from_name(&row.kind).is_some())
            && !row.label.trim().is_empty()
            && row.label.len() <= 120,
        "映射类型或名称无效"
    );
    ensure!(
        match row.port {
            Some(port) =>
                port != 0 && row.visitor.is_none() && matches!(row.kind.as_str(), "tcp" | "udp"),
            None => row.visitor.as_ref().is_some_and(|id| !id.is_empty()),
        },
        "原生端口映射需要端口，WSS 映射需要访问端"
    );
    if let Some(policy) = row.udp_policy {
        ensure!(
            row.port.is_some()
                && row.kind == "udp"
                && policy.responses <= 1024
                && policy.timeout_ms <= 60_000,
            "仅原生 UDP 映射支持响应预算，最多 1024 个响应和 60000 毫秒"
        );
    }
    ensure!(
        row.proxy_protocol.is_none()
            || (row.port.is_some()
                && (row.kind == "tcp"
                    || (row.kind == "udp"
                        && row.proxy_protocol == Some(protocol::proxy_protocol::Version::V2)))),
        "原生 TCP 支持 PROXY v1/v2，原生 UDP 仅支持 PROXY v2"
    );
    Ok(())
}
