#![forbid(unsafe_code)]

//! 存储接口统一领域操作，驱动与 SQL 方言由各数据库适配层负责

mod accounts;
mod bandwidth;
pub mod configuration_history;
pub mod device_extensions;
mod device_key;
pub mod device_logs;
pub mod device_rotation;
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
mod repository;
pub use repository::PortPoolFilter;
mod resources;
mod rotation_authorization;
mod source_rule;
pub use device_key::mqtt_access::{
    ClientMqttAccess, ClientMqttBinding, ClientMqttSummary, MqttAuthentication,
    MqttCredentialInUse, valid_mqtt_identifier,
};
pub use mappings::lifecycle::{ChangePhase, MappingAssignment, MappingChange};
pub use mappings::route_quota::{QuotaDirection, RouteQuotaRow};
pub use source_rule::{SourceLookup, SourceRule};
mod schema;
pub mod ssh_grants;
mod upgrade;
mod visitor_operations;
mod write_queue;
pub use accounts::target_presets;
pub use accounts::{
    AccessChange, Account, AccountAccessUpdate, DeviceAccess, DeviceAccessUpdate, DeviceDeletion,
};
pub use device_key::{
    ClientCertificateBundle, DeviceKeyCipher, Issued, authorize, authorize_control,
};
pub use device_rotation::{DeviceRotationError, RotationAction};
pub use native_backends::{NativeBackend, normalize_native_health, validate_native_backends};
pub use public_ingress::acme::{
    DomainAcmeFailure, DomainAcmeJob, DomainAcmeOutcome, DomainAcmePolicy, DomainAcmePolicyInput,
    DomainAcmeProvider,
};
pub use public_ingress::{
    DomainCertificate, DomainCertificateMaterial, MAX_PUBLIC_BACKENDS, PublicBackend, PublicDomain,
    PublicHealthCheck, PublicHealthKind, PublicKind, PublicListenerPort, PublicRoute,
    PublicRouteChange, PublicRouteConfig, PublicSocketProtocol, PublicSocketTarget, RouteIngress,
    normalize_public_domain, normalize_public_host,
};
pub use resources::{
    AccessAction, AccessPolicy, BindingChange, PortAvailability, PortGroup, PortGroupDeletion,
    PortGroupInput, PortPoolEntry, PortScope, SecurityChange, SecurityGroup, SecurityGroupImpact,
    SecurityGroupInput, SecurityProtocol, SecurityRule,
};
pub use upgrade::gateway::{GATEWAY_LEASE_DURATION, GatewayElection, GatewayLease};
pub use upgrade::maintenance;
pub use upgrade::transfer;
pub use visitor_operations::{
    VisitorAccess, VisitorConfigOperation, VisitorConfigWrite, VisitorDispatchOutcome, VisitorInput,
};

use anyhow::{Result, ensure};
use repository::{NativeTransaction, native_transaction};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{borrow::Cow, sync::Arc};
use tunnel_pki as pki;
use tunnel_protocol as protocol;
use write_queue::WriteQueue;

#[derive(Clone, Copy)]
pub enum Backend {
    Sqlite,
    Postgres,
    Mysql,
}

pub struct Database {
    sqlite_writer: Option<Arc<WriteQueue>>,
    sqlite_checkpoint: Option<upgrade::maintenance::checkpoint::Checkpoint>,
    backend: Backend,
    repository: repository::Repository,
    _sqlite_runtime_lock: Option<std::fs::File>,
}

impl Database {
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

    pub async fn toggle_mapping(&self, owner: &str, path: &str, enabled: bool) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        let Some(mut mapping) = self.account_mapping_in(&mut tx, owner, path).await? else {
            return Ok(false);
        };
        if mapping.enabled == enabled {
            return Ok(true);
        }
        mapping.enabled = enabled;
        let result = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE account_routes SET enabled=? WHERE owner=? AND path=?",
            )))
            .bind(i64::from(enabled))
            .bind(owner)
            .bind(path)
            .execute(connection)
            .await?
            .rows_affected()
        });
        if result == 0 {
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

#[derive(Serialize, Clone)]
pub struct Client {
    pub id: String,
    pub label: String,
    pub rotate: i64,
    #[serde(skip)]
    pub mqtt_access: Option<ClientMqttSummary>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub path: String,
    pub label: String,
    pub kind: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_policy: Option<UdpPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_protocol: Option<protocol::target::TargetProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_idle_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_adapter: Option<protocol::target::TargetAdapter>,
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

impl Mapping {
    pub fn supports_native_health(&self) -> bool {
        self.port.is_some()
            && self.kind == "tcp"
            && matches!(
                self.target_protocol,
                None | Some(protocol::target::TargetProtocol::Tcp)
            )
    }

    pub fn target_settings(&self) -> protocol::target::TargetSettings {
        protocol::target::TargetSettings {
            target_protocol: self.target_protocol,
            target_idle_ms: self.target_idle_ms,
            target_adapter: self.target_adapter.clone(),
        }
    }
}

impl PartialEq for Mapping {
    fn eq(&self, other: &Self) -> bool {
        // 工作代次只随运行快照走，业务字段比较仍面向实际配置内容。
        self.path == other.path
            && self.label == other.label
            && self.kind == other.kind
            && self.provider == other.provider
            && self.port == other.port
            && self.udp_policy == other.udp_policy
            && self.target_protocol == other.target_protocol
            && self.target_idle_ms == other.target_idle_ms
            && self.target_adapter == other.target_adapter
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
    let mut tx = db.begin_native_write().await?;
    let secret = db.insert_mapping(&mut tx, owner, row).await?;
    db.record_mapping_write(&mut tx, owner, row, "create")
        .await?;
    tx.commit().await?;
    Ok(secret)
}

impl Database {
    async fn insert_mapping(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        row: &Mapping,
    ) -> Result<Option<String>> {
        let statement = self.sql(
            "INSERT INTO account_routes(owner,path,label,kind,provider,target,enabled)
             SELECT ?,?,?,?,?,?,? FROM client_owners
             WHERE client_id=? AND owner=?",
        );
        let result = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(&row.path)
                .bind(&row.label)
                .bind(&row.kind)
                .bind(&row.provider)
                .bind(mappings::target::legacy_authority(&row.target))
                .bind(i64::from(row.enabled))
                .bind(&row.provider)
                .bind(owner)
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(result == 1, "提供端客户端不存在或不属于当前工作区");
        self.save_mapping_target(tx, owner, row).await?;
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
    let settings = row.target_settings();
    protocol::validate_target_endpoint(&row.target)?;
    let visitor_kind = protocol::managed_visitors::Kind::from_name(&row.kind)
        .ok_or_else(|| anyhow::anyhow!("映射类型无效"))?;
    let ingress = visitor_kind.transport();
    settings.validate(ingress)?;
    let target = settings.protocol(ingress);
    if row.port.is_some() {
        ensure!(
            !settings.requires_datagrams() || row.udp_policy.is_none(),
            "跨协议 UDP 映射需要会话模式"
        );
        ensure!(
            row.proxy_protocol.is_none()
                || matches!(
                    (ingress, target),
                    (protocol::Kind::Tcp, protocol::target::TargetProtocol::Tcp)
                        | (protocol::Kind::Udp, protocol::target::TargetProtocol::Udp)
                ),
            "跨协议映射不支持 PROXY 协议"
        );
    } else {
        if visitor_kind == protocol::managed_visitors::Kind::Xtcp {
            ensure!(settings.is_empty(), "XTCP 直连仅支持 TCP 目标");
            protocol::validate_target(row.target.parse()?)?;
        }
    }
    ensure!(
        (matches!(row.kind.as_str(), "tcp" | "udp")
            || protocol::PrivateKind::from_name(&row.kind).is_some())
            && !row.label.trim().is_empty()
            && row.label.len() <= 120,
        "映射类型或名称无效"
    );
    ensure!(
        row.port
            .is_none_or(|port| port != 0 && matches!(row.kind.as_str(), "tcp" | "udp")),
        "原生穿透仅支持非零端口的 TCP 或 UDP"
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
            || (row.port.is_some() && matches!(row.kind.as_str(), "tcp" | "udp")),
        "PROXY v2 仅支持原生 TCP 或 UDP 映射"
    );
    Ok(())
}

/// 读取历史数据库快照时规范化旧版本字段，管理 API 继续严格校验新输入。
fn decode_persisted_route<T: DeserializeOwned>(settings: &str) -> serde_json::Result<T> {
    serde_json::from_str(settings).or_else(|original| {
        let mut row: serde_json::Value = serde_json::from_str(settings)?;
        let Some(version) = row
            .get_mut("proxy_protocol")
            .filter(|value| value.as_str() == Some("v1"))
        else {
            return Err(original);
        };
        *version = serde_json::Value::String("v2".to_owned());
        serde_json::from_value(row)
    })
}
