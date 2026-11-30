//! 访问者授权与业务映射分开保存，默认访问者兼容既有配置。

use crate::{Database, row};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, any::AnyRow};
use std::net::SocketAddr;
use tunnel_protocol::{PrivateKind, managed_visitors::XtcpRetryPolicy, validate_path};

pub(crate) mod audit;
mod fallback;
pub(crate) mod managed;
pub(crate) mod xtcp_retry;
pub use audit::{VisitorConfigOperation, VisitorConfigWrite, VisitorDispatchOutcome};
pub(crate) use fallback::SCHEMA as MANAGED_VISITOR_XTCP_FALLBACK_SCHEMA;

pub(super) const VISITOR_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS visitor_access (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, visitor VARCHAR(36) NOT NULL,
    enabled BIGINT NOT NULL CHECK(enabled IN (0,1)), additional BIGINT NOT NULL CHECK(additional IN (0,1)),
    listen_addr VARCHAR(80) NOT NULL DEFAULT '',
    PRIMARY KEY(owner,path,visitor),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE,
    FOREIGN KEY(visitor) REFERENCES devices(id)
);
"#;

#[derive(Serialize)]
pub struct VisitorAccess {
    pub path: String,
    pub label: String,
    pub kind: String,
    pub device: String,
    pub enabled: bool,
    pub primary: bool,
    pub mapping_enabled: bool,
    pub listen: Option<SocketAddr>,
    pub gateway_endpoint: Option<String>,
    pub xtcp_retry: Option<XtcpRetryPolicy>,
    pub xtcp_fallback: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisitorInput {
    pub path: String,
    pub device: String,
    pub enabled: bool,
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub gateway_endpoint: Option<String>,
    pub xtcp_retry: Option<XtcpRetryPolicy>,
    #[serde(default)]
    pub xtcp_fallback: Option<String>,
}

impl VisitorInput {
    pub fn validate(&self) -> Result<()> {
        validate_path(&self.path)?;
        ensure!(
            self.listen
                .is_none_or(|addr| addr.ip().is_loopback() && addr.port() != 0),
            "访问者监听地址必须是非零回环端口"
        );
        ensure!(
            self.listen.is_some() == self.gateway_endpoint.is_some()
                && self
                    .gateway_endpoint
                    .as_deref()
                    .is_none_or(managed::valid_endpoint),
            "监听地址和合法业务入口必须同时设置"
        );
        ensure!(
            self.xtcp_retry
                .is_none_or(|policy| self.listen.is_some() && policy.valid()),
            "XTCP 重试需要配置监听，且参数须在允许范围内"
        );
        if let Some(path) = &self.xtcp_fallback {
            validate_path(path)?;
            ensure!(
                self.listen.is_some() && path != &self.path,
                "XTCP 备用路径须使用另一个 STCP 映射"
            );
        }
        Ok(())
    }
}

impl FromRow<'_, AnyRow> for VisitorAccess {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        let listen: String = row.try_get("listen_addr")?;
        let listen = if listen.is_empty() {
            None
        } else {
            Some(listen.parse().map_err(|error| sqlx::Error::ColumnDecode {
                index: "listen_addr".into(),
                source: Box::new(error),
            })?)
        };
        Ok(Self {
            path: row.try_get("path")?,
            label: row::utf8(row, "label")?,
            kind: row::utf8(row, "kind")?,
            device: row.try_get("device")?,
            enabled: row.try_get::<i64, _>("access_enabled")? != 0,
            primary: row.try_get::<i64, _>("main_device")? != 0,
            mapping_enabled: row.try_get::<i64, _>("enabled")? != 0,
            listen,
            gateway_endpoint: row.try_get("gateway_endpoint")?,
            xtcp_retry: xtcp_retry::read_policy(row)?,
            xtcp_fallback: row.try_get("fallback_path")?,
        })
    }
}

impl Database {
    /// 为诊断选择未吊销的授权访问设备，用于监听配置与设备授权变更。
    pub async fn diagnostic_visitor(
        &self,
        owner: &str,
        path: &str,
        now: i64,
    ) -> Result<Option<(String, i64)>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT d.id,COALESCE(g.expires_at,0) FROM account_routes r JOIN device_owners o ON o.owner=r.owner \
             JOIN devices d ON d.id=o.device AND d.role='visitor' \
             LEFT JOIN visitor_access a ON a.owner=r.owner AND a.path=r.path AND a.visitor=d.id \
             LEFT JOIN private_access_grants g ON g.owner=r.owner AND g.path=r.path AND g.visitor=d.id \
                 AND r.kind IN ('stcp','sudp','xtcp') \
             WHERE r.owner=? AND r.path=? AND COALESCE(a.enabled,1)=1 AND ( \
                 (g.visitor IS NULL AND (r.visitor=d.id OR a.additional=1)) OR \
                 (g.revoked=0 AND g.starts_at<=? AND g.expires_at>?)) \
             AND NOT EXISTS(SELECT 1 FROM device_revocations v WHERE v.device=d.id) ORDER BY d.id LIMIT 1",
        ))
        .bind(owner)
        .bind(path)
        .bind(now)
        .bind(now)
        .fetch_optional(self.read_pool())
        .await?)
    }

    pub async fn visitor_access_list(&self, owner: &str) -> Result<Vec<VisitorAccess>> {
        // 两段查询各自使用所属账号索引，组合后保留既有默认访问者。
        let primary: Vec<VisitorAccess> = sqlx::query_as(&self.sql(
            "SELECT r.path,r.label,r.kind,r.visitor AS device,r.enabled, \
                    COALESCE(a.enabled,1 + (r.enabled-r.enabled)) AS access_enabled, \
                    1 + (r.enabled-r.enabled) AS main_device,COALESCE(a.listen_addr,'') AS listen_addr, \
                    e.endpoint AS gateway_endpoint,x.direct_timeout_ms,x.min_retry_interval_seconds,x.max_retries_per_hour,f.fallback_path \
             FROM account_routes r LEFT JOIN visitor_access a \
               ON a.owner=r.owner AND a.path=r.path AND a.visitor=r.visitor \
             LEFT JOIN managed_visitor_endpoints e ON e.owner=a.owner AND e.path=a.path AND e.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_retry x ON x.owner=a.owner AND x.path=a.path AND x.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_fallback f ON f.owner=a.owner AND f.path=a.path AND f.visitor=a.visitor \
             WHERE r.owner=? ORDER BY r.path LIMIT 500",
        )).bind(owner).fetch_all(self.read_pool()).await?;
        let additional: Vec<VisitorAccess> = sqlx::query_as(&self.sql(
            "SELECT r.path,r.label,r.kind,a.visitor AS device,r.enabled,a.enabled AS access_enabled, \
                    (r.enabled-r.enabled) AS main_device,a.listen_addr,e.endpoint AS gateway_endpoint, \
                    x.direct_timeout_ms,x.min_retry_interval_seconds,x.max_retries_per_hour,f.fallback_path \
             FROM visitor_access a INNER JOIN account_routes r ON r.owner=a.owner AND r.path=a.path \
             LEFT JOIN managed_visitor_endpoints e ON e.owner=a.owner AND e.path=a.path AND e.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_retry x ON x.owner=a.owner AND x.path=a.path AND x.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_fallback f ON f.owner=a.owner AND f.path=a.path AND f.visitor=a.visitor \
             WHERE a.owner=? AND a.additional=1 AND a.visitor<>r.visitor \
             ORDER BY r.path,a.visitor LIMIT 500",
        )).bind(owner).fetch_all(self.read_pool()).await?;
        Ok(primary.into_iter().chain(additional).collect())
    }

    /// 调用方串行化映射和授权更新。
    pub async fn save_visitor_access(
        &self,
        owner: &str,
        input: &VisitorInput,
    ) -> Result<Option<VisitorConfigWrite>> {
        input.validate()?;
        let device = sqlx::query_scalar::<_, String>(&self.sql(
            "SELECT d.id FROM devices d INNER JOIN device_owners o ON o.device=d.id \
             WHERE o.owner=? AND d.id=? AND d.role='visitor'",
        ))
        .bind(owner)
        .bind(&input.device)
        .fetch_optional(self.read_pool())
        .await?;
        ensure!(device.is_some(), "请选择本账号的访问设备");

        let mut tx = self.begin_write().await?;
        let Some(route) = sqlx::query(
            &self.sql("SELECT visitor,kind FROM account_routes WHERE owner=? AND path=?"),
        )
        .bind(owner)
        .bind(&input.path)
        .fetch_optional(&mut **tx)
        .await?
        else {
            return Ok(None);
        };
        let visitor: String = route.try_get("visitor")?;
        let kind = row::utf8(&route, "kind")?;
        ensure!(
            (input.xtcp_retry.is_none() && input.xtcp_fallback.is_none()) || kind == "xtcp",
            "仅 XTCP 映射允许设置重试策略或备用路径"
        );
        let transport =
            PrivateKind::from_name(&kind).map_or(kind.as_str(), |kind| kind.transport().name());
        let primary = visitor == input.device;
        let listen = input
            .listen
            .map_or_else(String::new, |addr| addr.to_string());
        if input.enabled && !listen.is_empty() {
            let conflict = sqlx::query_scalar::<_, String>(&self.sql(
                "SELECT a.path FROM visitor_access a JOIN account_routes r ON a.owner=r.owner AND a.path=r.path \
                 WHERE a.owner=? AND a.visitor=? AND a.listen_addr=? AND a.path<>? AND a.enabled=1 \
                   AND (a.additional=1 OR r.visitor=a.visitor) \
                   AND (CASE WHEN r.kind IN ('stcp','xtcp') THEN 'tcp' WHEN r.kind='sudp' THEN 'udp' ELSE r.kind END)=? LIMIT 1",
            )).bind(owner).bind(&input.device).bind(&listen).bind(&input.path).bind(transport)
                .fetch_optional(&mut **tx).await?;
            ensure!(conflict.is_none(), "该设备的同协议监听地址已使用");
        }
        let exists =
            sqlx::query_scalar::<_, i64>(&self.sql(
                "SELECT additional FROM visitor_access WHERE owner=? AND path=? AND visitor=?",
            ))
            .bind(owner)
            .bind(&input.path)
            .bind(&input.device)
            .fetch_optional(&mut **tx)
            .await?;
        let enabled = i64::from(input.enabled);
        let additional = i64::from(!primary || exists == Some(1));
        if exists.is_some() {
            sqlx::query(&self.sql(
                "UPDATE visitor_access SET enabled=?,additional=?,listen_addr=? WHERE owner=? AND path=? AND visitor=?",
            )).bind(enabled).bind(additional).bind(listen)
                .bind(owner).bind(&input.path).bind(&input.device).execute(&mut **tx).await?;
        } else {
            sqlx::query(&self.sql(
                "INSERT INTO visitor_access(owner,path,visitor,enabled,additional,listen_addr) VALUES (?,?,?,?,?,?)",
            )).bind(owner).bind(&input.path).bind(&input.device)
                .bind(enabled).bind(additional).bind(listen).execute(&mut **tx).await?;
        }
        sqlx::query(
            &self.sql(
                "DELETE FROM managed_visitor_endpoints WHERE owner=? AND path=? AND visitor=?",
            ),
        )
        .bind(owner)
        .bind(&input.path)
        .bind(&input.device)
        .execute(&mut **tx)
        .await?;
        if let Some(endpoint) = &input.gateway_endpoint {
            let saved =
                sqlx::query_scalar::<_, i64>(&self.sql(
                    "SELECT COUNT(*) FROM managed_visitor_endpoints WHERE owner=? AND visitor=?",
                ))
                .bind(owner)
                .bind(&input.device)
                .fetch_one(&mut **tx)
                .await?;
            ensure!(
                saved < tunnel_protocol::managed_visitors::MAX_ROUTES as i64,
                "设备访问者监听超过配置上限"
            );
            sqlx::query(&self.sql("INSERT INTO managed_visitor_endpoints(owner,path,visitor,endpoint) VALUES(?,?,?,?)"))
                .bind(owner).bind(&input.path).bind(&input.device).bind(endpoint).execute(&mut **tx).await?;
        }
        self.save_xtcp_retry(
            &mut tx,
            (owner, &input.path, &input.device),
            input.xtcp_retry,
        )
        .await?;
        self.save_xtcp_fallback(
            &mut tx,
            (owner, &input.path, &input.device),
            input.xtcp_fallback.as_deref(),
        )
        .await?;
        let action = if !input.enabled {
            "disable"
        } else if input.listen.is_none() {
            "clear"
        } else {
            "enable"
        };
        let operation = self
            .save_visitor_operation(&mut tx, (owner, &input.path, &input.device), action)
            .await?;
        tx.commit().await?;
        Ok(Some(operation))
    }

    /// 仅删除额外授权；默认访问者经停用保留明确拒绝记录。
    pub async fn remove_visitor_access(
        &self,
        owner: &str,
        path: &str,
        device: &str,
    ) -> Result<Option<VisitorConfigWrite>> {
        validate_path(path)?;
        let mut tx = self.begin_write().await?;
        let result = sqlx::query(&self.sql(
            "DELETE FROM visitor_access WHERE owner=? AND path=? AND visitor=? AND additional=1 \
             AND EXISTS(SELECT 1 FROM account_routes r WHERE r.owner=? AND r.path=? AND r.visitor<>?)",
        )).bind(owner).bind(path).bind(device)
            .bind(owner).bind(path).bind(device).execute(&mut **tx).await?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        {
            sqlx::query(&self.sql(
                "UPDATE private_access_grants SET revoked=1 WHERE owner=? AND path=? AND visitor=?",
            ))
            .bind(owner)
            .bind(path)
            .bind(device)
            .execute(&mut **tx)
            .await?;
        }
        let operation = self
            .save_visitor_operation(&mut tx, (owner, path, device), "delete")
            .await?;
        tx.commit().await?;
        Ok(Some(operation))
    }
}
