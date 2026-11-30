#![forbid(unsafe_code)]

//! 存储接口统一领域操作，驱动与 SQL 方言由各数据库适配层负责

mod accounts;
mod bandwidth;
pub mod device_rotation;
pub mod gateway_rotation;
pub mod history;
mod mappings;
mod native_backends;
pub mod notifications;
mod private_access;
pub mod protocol_catalog;
mod public_ingress;
pub use private_access::authorize_private;
mod resources;
mod row;
mod schema;
mod visitor_operations;
pub use accounts::Account;
pub use native_backends::{NativeBackend, validate_native_backends};
pub use public_ingress::{
    MAX_PUBLIC_BACKENDS, PublicBackend, PublicDomain, PublicHealthCheck, PublicHealthKind,
    PublicKind, PublicRoute, PublicRouteConfig, normalize_public_domain, normalize_public_host,
};
pub use resources::{
    AccessAction, AccessPolicy, PortAvailability, PortGroup, PortGroupInput, PortPoolEntry,
    PortScope, SecurityGroup, SecurityGroupInput, SecurityProtocol, SecurityRule,
};
use schema::SCHEMA;
pub use visitor_operations::{VisitorAccess, VisitorInput};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{AnyPool, FromRow, Row, any::AnyRow};
use std::{borrow::Cow, sync::Arc};
use tunnel_pki as pki;
use tunnel_protocol as protocol;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub enum Backend {
    Sqlite,
    Postgres,
    Mysql,
}

pub struct Database {
    pool: AnyPool,
    backend: Backend,
}

impl Database {
    pub async fn initialize(pool: AnyPool, backend: Backend) -> Result<Self> {
        let statements = [
            SCHEMA,
            bandwidth::SCHEMA,
            native_backends::SCHEMA,
            device_rotation::SCHEMA,
            gateway_rotation::GATEWAY_ROTATION_SCHEMA,
            history::HISTORY_SCHEMA,
            history::FLOW_JOURNAL_SCHEMA,
            resources::RESOURCE_SCHEMA,
            visitor_operations::VISITOR_SCHEMA,
            private_access::PRIVATE_SCHEMA,
            protocol_catalog::SCHEMA,
            public_ingress::PUBLIC_SCHEMA,
            notifications::SCHEMA,
        ]
        .into_iter()
        .flat_map(|schema| schema.split(';'))
        .map(str::trim)
        .filter(|s| !s.is_empty());
        for statement in statements {
            let statement = if matches!(backend, Backend::Mysql) {
                format!("{statement} ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin")
            } else {
                statement.to_owned()
            };
            sqlx::query(&statement).execute(&pool).await?;
        }
        let database = Self { pool, backend };
        database.seed_gateway_rotation().await?;
        database.seed_port_resources().await?;
        database.seed_notifications().await?;
        Ok(database)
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
        Ok(sqlx::query_as(
            &self.sql("SELECT * FROM account_routes WHERE owner=? ORDER BY path LIMIT 500"),
        )
        .bind(owner)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn find_mapping(
        &self,
        path: &str,
        visitor: &str,
        kind: &str,
    ) -> Result<Option<(Mapping, String)>> {
        let row = sqlx::query(&self.sql(
            "SELECT r.* FROM device_owners o INNER JOIN account_routes r ON r.owner=o.owner \
             LEFT JOIN visitor_access a ON a.owner=r.owner AND a.path=r.path AND a.visitor=o.device \
             WHERE o.device=? AND r.path=? AND r.kind=? AND r.enabled=1 \
               AND ((r.visitor=o.device AND COALESCE(a.enabled,1)=1) OR (a.additional=1 AND a.enabled=1))",
        ))
        .bind(visitor)
        .bind(path)
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| Ok((Mapping::from_row(&row)?, row.try_get("owner")?)))
            .transpose()
    }

    pub async fn toggle_mapping(&self, owner: &str, path: &str, enabled: bool) -> Result<bool> {
        let result =
            sqlx::query(&self.sql("UPDATE account_routes SET enabled=? WHERE owner=? AND path=?"))
                .bind(i64::from(enabled))
                .bind(owner)
                .bind(path)
                .execute(&self.pool)
                .await?;
        if result.rows_affected() != 0 {
            return Ok(true);
        }
        Ok(sqlx::query_scalar::<_, i64>(
            &self.sql("SELECT enabled FROM account_routes WHERE owner=? AND path=?"),
        )
        .bind(owner)
        .bind(path)
        .fetch_optional(&self.pool)
        .await?
        .is_some())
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

pub struct Issued {
    pub chain: String,
    pub expires: i64,
}

impl FromRow<'_, AnyRow> for Issued {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            chain: row::utf8(row, "chain")?,
            expires: row.try_get("expires")?,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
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
    pub target: String,
    pub enabled: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UdpPolicy {
    pub responses: u16,
    pub timeout_ms: u32,
}

pub async fn invite(
    db: &Database,
    owner: &str,
    label: &str,
    role: &str,
) -> Result<(String, String)> {
    ensure!(
        !label.trim().is_empty() && label.len() <= 120,
        "设备名称无效"
    );
    ensure!(matches!(role, "provider" | "visitor"), "设备角色无效");
    let id = Uuid::new_v4().to_string();
    let token = pki::random_secret();
    let mut tx = db.pool.begin().await?;
    sqlx::query(&db.sql("INSERT INTO devices (id,label,role) VALUES(?,?,?)"))
        .bind(&id)
        .bind(label)
        .bind(role)
        .execute(&mut *tx)
        .await?;
    sqlx::query(&db.sql("INSERT INTO device_owners(device,owner) VALUES(?,?)"))
        .bind(&id)
        .bind(owner)
        .execute(&mut *tx)
        .await?;
    sqlx::query(&db.sql("INSERT INTO enrollment (digest,device,expires) VALUES(?,?,?)"))
        .bind(pki::fingerprint(token.as_bytes()))
        .bind(&id)
        .bind(pki::now() + 600)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((id, token))
}

pub async fn authorize(db: &Database, fingerprint: &str) -> Result<(Device, i64)> {
    let row = sqlx::query(&db.sql("SELECT d.id,d.label,d.role,d.rotate,c.expires FROM devices d JOIN certificates c ON c.device=d.id LEFT JOIN device_identities i ON i.device=d.id WHERE c.fingerprint=? AND c.expires>? AND (i.device IS NULL OR i.fingerprint=c.fingerprint) AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=d.id)"))
        .bind(fingerprint).bind(pki::now()).fetch_one(&db.pool).await?;
    Ok((Device::from_row(&row)?, row.try_get("expires")?))
}

/// 只为设备的候选证书开放控制客户端持钥确认。
pub async fn authorize_control(db: &Database, fingerprint: &str) -> Result<(Device, i64)> {
    let row = sqlx::query(&db.sql("SELECT d.id,d.label,d.role,d.rotate,c.expires FROM devices d JOIN certificates c ON c.device=d.id LEFT JOIN device_identities i ON i.device=d.id WHERE c.fingerprint=? AND c.expires>? AND (i.device IS NULL OR i.fingerprint=c.fingerprint OR EXISTS(SELECT 1 FROM device_rotation_operations o WHERE o.device=d.id AND o.candidate_fingerprint=c.fingerprint AND o.expected_generation=i.generation AND o.status IN ('verifying','needs_attention'))) AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=d.id)"))
        .bind(fingerprint).bind(pki::now()).fetch_one(&db.pool).await?;
    Ok((Device::from_row(&row)?, row.try_get("expires")?))
}

pub async fn enroll_device(
    db: &Database,
    issuer: &Arc<pki::Issuer>,
    token: String,
    csr: String,
) -> Result<Issued> {
    ensure!(csr.len() <= 4096, "证书申请过大");
    let hash = pki::fingerprint(csr.as_bytes());
    let digest = pki::fingerprint(token.as_bytes());
    let device = sqlx::query_scalar::<_, String>(&db.sql(
        "SELECT device FROM enrollment WHERE digest=? AND expires>? AND (csr IS NULL OR csr=?)",
    ))
    .bind(&digest)
    .bind(pki::now())
    .bind(&hash)
    .fetch_one(&db.pool)
    .await?;
    if let Some(cert) = existing(db, &device, &hash).await? {
        return Ok(cert);
    }
    let issuer = issuer.clone();
    let device_name = device.clone();
    let (chain, expires) =
        tokio::task::spawn_blocking(move || issuer.device(&device_name, &csr)).await??;
    let fingerprint = pki::fingerprint(pki::certificates(&chain)?[0].as_ref());
    let mut tx = db.pool.begin().await?;
    db.lock_device(&mut tx, &device).await?;
    db.ensure_device_usable(&mut tx, &device).await?;
    let affected = sqlx::query(
        &db.sql("UPDATE enrollment SET csr=? WHERE digest=? AND expires>? AND csr IS NULL"),
    )
    .bind(&hash)
    .bind(&digest)
    .bind(pki::now())
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if affected == 0 {
        let authorized: Option<String> = sqlx::query_scalar(
            &db.sql("SELECT device FROM enrollment WHERE digest=? AND expires>? AND csr=?"),
        )
        .bind(&digest)
        .bind(pki::now())
        .bind(&hash)
        .fetch_optional(&mut *tx)
        .await?;
        ensure!(
            authorized.as_deref() == Some(device.as_str()),
            "注册授权已使用或过期"
        );
    }
    sqlx::query(&db.sql("INSERT INTO certificates (fingerprint,device,csr,chain,expires) VALUES(?,?,?,?,?) ON CONFLICT(device,csr) DO NOTHING"))
        .bind(fingerprint).bind(&device).bind(&hash).bind(chain).bind(expires).execute(&mut *tx).await?;
    let stored = sqlx::query_scalar::<_, String>(
        &db.sql("SELECT fingerprint FROM certificates WHERE device=? AND csr=?"),
    )
    .bind(&device)
    .bind(&hash)
    .fetch_one(&mut *tx)
    .await?;
    db.activate_enrollment(&mut tx, &device, &stored).await?;
    tx.commit().await?;
    existing(db, &device, &hash)
        .await?
        .ok_or_else(|| anyhow::anyhow!("签发记录缺失"))
}

async fn existing(db: &Database, device: &str, hash: &str) -> Result<Option<Issued>> {
    Ok(sqlx::query_as(
        &db.sql("SELECT chain,expires FROM certificates WHERE device=? AND csr=? AND expires>?"),
    )
    .bind(device)
    .bind(hash)
    .bind(pki::now())
    .fetch_optional(&db.pool)
    .await?)
}

pub async fn create_mapping(db: &Database, owner: &str, row: &Mapping) -> Result<Option<String>> {
    validate_mapping(row)?;
    let mut tx = db.pool.begin().await?;
    let result = sqlx::query(&db.sql("INSERT INTO account_routes(owner,path,label,kind,provider,visitor,target,enabled) SELECT ?,?,?,?,?,?,?,? FROM devices d JOIN device_owners o ON o.device=d.id WHERE d.id=? AND d.role='provider' AND o.owner=? AND EXISTS(SELECT 1 FROM devices v JOIN device_owners vo ON vo.device=v.id WHERE v.id=? AND v.role='visitor' AND vo.owner=?)"))
        .bind(owner).bind(&row.path).bind(&row.label).bind(&row.kind).bind(&row.provider).bind(&row.visitor)
        .bind(&row.target).bind(i64::from(row.enabled)).bind(&row.provider).bind(owner)
        .bind(&row.visitor).bind(owner).execute(&mut *tx).await?;
    ensure!(result.rows_affected() == 1, "设备不存在或角色不匹配");
    let secret = if protocol::PrivateKind::from_name(&row.kind).is_some() {
        Some(db.insert_private_access(&mut tx, owner, &row.path).await?)
    } else {
        None
    };
    tx.commit().await?;
    Ok(secret)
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
        row.proxy_protocol.is_none() || (row.port.is_some() && row.kind == "tcp"),
        "仅原生 TCP 映射支持 PROXY 协议"
    );
    Ok(())
}
