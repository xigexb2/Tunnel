//! TLS 握手阶段按实际入口端口、域名授权及 SNI 唯一确定透传或终止。

use super::{PublicKind, PublicRouteConfig, PublicRouteConflict, normalize_public_host};
use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Result, ensure};
use sqlx::Row;
use std::net::Ipv4Addr;

/// 对规范主机名按精确域名、最近通配域、上级通配域的顺序生成匹配候选。
pub fn public_host_candidates(host: &str) -> Vec<String> {
    let mut names = vec![host.to_owned()];
    if host.parse::<Ipv4Addr>().is_err() {
        let mut labels = host;
        while let Some((_, suffix)) = labels.split_once('.') {
            if !suffix.contains('.') {
                break;
            }
            names.push(format!("*.{suffix}"));
            labels = suffix;
        }
    }
    names
}

impl Database {
    /// 仅读取配置顶层开关，避免对不同数据库使用字符串匹配判断 TLS 状态。
    fn web_tls_condition(&self) -> &'static str {
        match self.backend {
            Backend::Sqlite => "json_extract(r.settings,'$.web_tls')=1",
            Backend::Postgres => "CAST(r.settings AS jsonb)->>'web_tls'='true'",
            Backend::Mysql => "JSON_UNQUOTE(JSON_EXTRACT(r.settings,'$.web_tls'))='true'",
        }
    }

    /// 握手前只读取匹配域名的 TLS 类型，不载入后端目标和完整路由设置。
    pub async fn public_tls_route_kind(&self, host: &str, port: u16) -> Result<Option<PublicKind>> {
        let names = public_host_candidates(&normalize_public_host(host)?);
        let args = vec!["?"; names.len()].join(",");
        // 保留没有 TLS 路由的精确域名登记，禁止越过其归属使用其他账号的通配路由。
        let statement = format!(
            "SELECT DISTINCT d.host,d.owner,r.kind FROM public_domains d
             LEFT JOIN public_routes r ON r.host=d.host AND r.owner=d.owner AND r.enabled=1
                AND (r.kind IN ('https','wss') OR (r.kind='http' AND {}))
                AND EXISTS (SELECT 1 FROM public_web_ports w
                    JOIN ingress_port_pool pool ON pool.port=w.port
                    JOIN ingress_port_groups g ON g.id=pool.group_id
                    WHERE w.route_id=r.id AND w.protocol='tcp' AND w.port=? AND {})
             WHERE d.host IN ({args})",
            self.web_tls_condition(),
            self.route_grant_condition()
        );
        let statement = self.adapt_sql(&statement);
        let matches: Vec<(String, String, Option<String>)> = native_read!(self, pool, {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(&*statement)).bind(i64::from(port));
            for name in &names {
                query = query.bind(name);
            }
            query
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    Ok((
                        row.try_get_unchecked("host")?,
                        row.try_get_unchecked("owner")?,
                        row.try_get_unchecked("kind")?,
                    ))
                })
                .collect::<sqlx::Result<_>>()?
        });
        let mut owner = None;
        for name in names {
            for (_, account, kind) in matches.iter().filter(|(host, _, _)| host == &name) {
                if *owner.get_or_insert(account.as_str()) != account.as_str() {
                    return Ok(None);
                }
                match kind.as_deref() {
                    Some("https") => return Ok(Some(PublicKind::Https)),
                    Some("wss") => return Ok(Some(PublicKind::Wss)),
                    Some("http") => return Ok(Some(PublicKind::Http)),
                    _ => {}
                }
            }
        }
        Ok(None)
    }

    /// 同一端口的 TLS 客户端首包只有 SNI 可用，透传不能覆盖同一匹配范围内的终止路由。
    pub(super) async fn check_tls_share(
        &self,
        tx: &mut NativeTransaction,
        port: u16,
        config: &PublicRouteConfig,
        except_id: &str,
    ) -> Result<()> {
        let conflict = match config.kind {
            PublicKind::Https => format!(
                "(r.kind='wss' OR (r.kind='http' AND {}))",
                self.web_tls_condition()
            ),
            PublicKind::Wss => "r.kind='https'".into(),
            PublicKind::Http if config.web_tls => "r.kind='https'".into(),
            _ => return Ok(()),
        };
        let mut names = public_host_candidates(&config.host);
        names.dedup();
        let args = vec!["?"; names.len()].join(",");
        // 规范域名不含 % 和 _，通配记录还要反向匹配已登记的所有下级域名。
        let descendant = config
            .host
            .strip_prefix("*.")
            .map(|suffix| format!("%.{suffix}"));
        let like = if descendant.is_some() {
            " OR r.host LIKE ?"
        } else {
            ""
        };
        let lock = if matches!(self.backend, Backend::Sqlite) {
            ""
        } else {
            " FOR UPDATE"
        };
        let statement = format!(
            "SELECT w.port FROM public_web_ports w JOIN public_routes r ON r.id=w.route_id
             WHERE w.port=? AND w.protocol='tcp' AND r.enabled=1 AND r.id<>?
             AND {conflict} AND (r.host IN ({args}){like}) LIMIT 1{lock}"
        );
        let statement = self.adapt_sql(&statement);
        let occupied = native_transaction!(tx, connection, {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(i64::from(port))
                .bind(except_id);
            for name in &names {
                query = query.bind(name);
            }
            if let Some(pattern) = &descendant {
                query = query.bind(pattern);
            }
            query.fetch_optional(connection).await?.is_some()
        });
        ensure!(
            !occupied,
            PublicRouteConflict("同一端口的 HTTPS 透传和 TLS 终止不能使用相同或重叠的域名")
        );
        Ok(())
    }
}
