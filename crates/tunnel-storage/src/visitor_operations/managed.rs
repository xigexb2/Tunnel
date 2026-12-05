//! 已配置的监听和前端入口由设备控制连接按租户重新读取。

use super::xtcp_retry::read_policy;
use crate::{Database, repository::native_read};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use sqlx::Row;
use std::collections::HashSet;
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
    /// 读取应下发给指定客户端的访问端监听和目标配置
    pub async fn managed_visitor_routes(
        &self,
        owner: &str,
        device: &str,
        xtcp_retry: bool,
        visitor_source: bool,
        draining: &HashSet<String>,
    ) -> Result<Vec<Route>> {
        let now = tunnel_pki::now();
        let sql = self.sql(
            "SELECT a.path,a.listen_addr,r.kind,e.endpoint,r.enabled AS route_enabled, \
                 x.direct_timeout_ms,x.min_retry_interval_seconds,x.max_retries_per_hour, \
                 COALESCE(t.settings,'{}') AS target_settings, \
                 COALESCE(ft.settings,'{}') AS fallback_settings FROM visitor_access a \
             JOIN managed_visitor_endpoints e ON e.owner=a.owner AND e.path=a.path AND e.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_retry x ON x.owner=a.owner AND x.path=a.path AND x.visitor=a.visitor \
             JOIN account_routes r ON r.owner=a.owner AND r.path=a.path \
             LEFT JOIN account_route_targets t ON t.owner=r.owner AND t.path=r.path \
             LEFT JOIN managed_visitor_xtcp_fallback f ON r.kind='xtcp' \
                AND f.owner=a.owner AND f.path=a.path AND f.visitor=a.visitor \
             LEFT JOIN account_route_targets ft ON ft.owner=f.owner AND ft.path=f.fallback_path \
             LEFT JOIN private_access_grants g ON g.owner=a.owner AND g.path=a.path \
                AND g.visitor=a.visitor AND r.kind IN ('stcp','sudp','xtcp') \
             WHERE a.owner=? AND a.visitor=? AND a.enabled=1 AND (r.enabled=1 OR ?=1) AND a.listen_addr<>'' \
               AND r.provider<>a.visitor \
               AND (g.visitor IS NULL OR (g.revoked=0 AND g.starts_at<=? AND g.expires_at>?)) \
             ORDER BY r.enabled DESC,a.path",
        );
        let mut routes = Vec::new();
        native_read!(self, pool, {
            let mut rows = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(device)
                .bind(i64::from(!draining.is_empty()))
                .bind(now)
                .bind(now)
                .fetch(pool);
            while let Some(value) = rows.try_next().await? {
                let path: String = value.try_get_unchecked("path")?;
                let enabled = value.try_get::<i64, _>("route_enabled")? != 0;
                if !enabled && !draining.contains(&path) {
                    continue;
                }
                if routes.len() >= MAX_ROUTES {
                    ensure!(!enabled, "设备访问者监听超过配置上限");
                    break;
                }
                let kind = Kind::from_name(value.try_get_unchecked("kind")?)
                    .context("访问者映射业务类型无效")?;
                let listen: String = value.try_get_unchecked("listen_addr")?;
                let settings: String = value.try_get_unchecked("target_settings")?;
                let settings = crate::mappings::target::decode(&settings)?;
                let forward_source = settings
                    .target_adapter
                    .as_ref()
                    .is_some_and(|adapter| adapter.uses_source());
                if forward_source && !visitor_source {
                    continue;
                }
                let fallback_source = if kind == Kind::Xtcp && visitor_source {
                    let settings: String = value.try_get_unchecked("fallback_settings")?;
                    crate::mappings::target::decode(&settings)?
                        .target_adapter
                        .is_some_and(|adapter| adapter.uses_source())
                } else {
                    false
                };
                routes.push(Route {
                    path,
                    listen: listen.parse()?,
                    kind,
                    gateway_endpoint: value.try_get_unchecked("endpoint")?,
                    forward_source: (forward_source || fallback_source).then_some(true),
                    xtcp_retry: if xtcp_retry && kind == Kind::Xtcp {
                        read_policy(&value)?
                    } else {
                        None
                    },
                });
            }
        });
        routes.sort_unstable_by(|left, right| left.path.cmp(&right.path));
        Ok(routes)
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
                Some("ws" | "tls" | "tcp" | "quic") => uri.port_u16().is_some(),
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
