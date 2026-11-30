//! 已配置的监听和前端入口由设备控制连接按租户重新读取。

use super::xtcp_retry::read_policy;
use crate::{Database, row};
use anyhow::{Context, Result, ensure};
use sqlx::Row;
use tunnel_protocol::managed_visitors::{Kind, MAX_ROUTES, Route};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS managed_visitor_endpoints (
    owner VARCHAR(40) NOT NULL,
    path VARCHAR(128) NOT NULL,
    visitor VARCHAR(36) NOT NULL,
    endpoint VARCHAR(240) NOT NULL,
    PRIMARY KEY(owner,path,visitor),
    FOREIGN KEY(owner,path,visitor) REFERENCES visitor_access(owner,path,visitor) ON DELETE CASCADE
);
"#;

impl Database {
    pub async fn managed_visitor_routes(
        &self,
        owner: &str,
        device: &str,
        xtcp_retry: bool,
    ) -> Result<Vec<Route>> {
        let now = tunnel_pki::now();
        let rows = sqlx::query(&self.sql(
            "SELECT a.path,a.listen_addr,r.kind,e.endpoint, \
                 x.direct_timeout_ms,x.min_retry_interval_seconds,x.max_retries_per_hour FROM visitor_access a \
             JOIN managed_visitor_endpoints e ON e.owner=a.owner AND e.path=a.path AND e.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_retry x ON x.owner=a.owner AND x.path=a.path AND x.visitor=a.visitor \
             JOIN account_routes r ON r.owner=a.owner AND r.path=a.path \
             LEFT JOIN private_access_grants g ON g.owner=a.owner AND g.path=a.path \
                AND g.visitor=a.visitor AND r.kind IN ('stcp','sudp','xtcp') \
             WHERE a.owner=? AND a.visitor=? AND a.enabled=1 AND r.enabled=1 AND a.listen_addr<>'' \
               AND (a.additional=1 OR r.visitor=a.visitor) \
               AND (g.visitor IS NULL OR (g.revoked=0 AND g.starts_at<=? AND g.expires_at>?)) \
             ORDER BY a.path LIMIT ?",
        ))
        .bind(owner)
        .bind(device)
        .bind(now)
        .bind(now)
        .bind((MAX_ROUTES + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        ensure!(rows.len() <= MAX_ROUTES, "设备访问者监听超过配置上限");
        rows.into_iter()
            .map(|value| {
                let kind = Kind::from_name(&row::utf8(&value, "kind")?)
                    .context("访问者映射业务类型无效")?;
                let listen: String = value.try_get("listen_addr")?;
                let endpoint = row::utf8(&value, "endpoint")?;
                let route = Route {
                    path: row::utf8(&value, "path")?,
                    listen: listen.parse()?,
                    kind,
                    gateway_endpoint: endpoint,
                    xtcp_retry: if xtcp_retry && kind == Kind::Xtcp {
                        read_policy(&value)?
                    } else {
                        None
                    },
                };
                Ok(route)
            })
            .collect()
    }
}

pub(crate) fn valid_endpoint(raw: &str) -> bool {
    use http::Uri;
    raw.len() <= 240
        && raw.split_once("://").is_some_and(|(_, authority)| {
            !authority.is_empty() && !authority.contains(['/', '?', '#', '@'])
        })
        && raw.parse::<Uri>().is_ok_and(|uri| {
            let valid_transport = match uri.scheme_str() {
                Some("wss" | "https" | "https+h1" | "http" | "http+h1" | "http+h2") => true,
                Some("ws") => uri.port_u16().is_some(),
                _ => false,
            };
            valid_transport
                && uri.query().is_none()
                && uri.path() == "/"
                && uri
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && uri.port_u16() != Some(0)
                && uri.host().is_some_and(|host| !host.is_empty())
        })
}
