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

impl PublicRouteConfig {
    /// 只比较可由账号提交的业务字段，平台注册的内部钩子注解不参与停用判定。
    pub fn is_disable_only(&self, before: &PublicRouteConfig) -> bool {
        if self.enabled || !before.enabled {
            return false;
        }
        let mut previous = before.clone();
        previous.enabled = false;
        matches!(
            (serde_json::to_vec(self), serde_json::to_vec(&previous)),
            (Ok(new), Ok(old)) if new == old
        )
    }

    /// TLS 由平台终止时必须有有效证书；HTTPS 透传由业务目标自行完成握手。
    pub fn requires_certificate(&self) -> bool {
        use tunnel_protocol::endpoint_ingress::Kind;
        self.web_tls
            || self.web_http3
            || self.kind == PublicKind::Wss
            || matches!(self.endpoint_protocol, Some(Kind::Tls | Kind::Quic))
    }
}

impl Database {
    /// 与手动证书维护、续签共用域名写锁。精确证书过期时不能切换到通配证书。
    pub(super) async fn require_route_certificate(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        host: &str,
    ) -> Result<()> {
        let wildcard = host.split_once('.').and_then(|(label, suffix)| {
            (label != "*" && suffix.contains('.') && host.parse::<Ipv4Addr>().is_err())
                .then(|| format!("*.{suffix}"))
        });
        // MySQL 事务先前可能已读取旧快照，必须使用加锁读核对当前证书。
        let statement = self.sql(match self.backend {
            Backend::Sqlite => "SELECT expires_at FROM public_domain_certificates WHERE host=? AND owner=?",
            Backend::Mysql | Backend::Postgres => "SELECT expires_at FROM public_domain_certificates WHERE host=? AND owner=? FOR UPDATE",
        });
        for domain in std::iter::once(host).chain(wildcard.as_deref()) {
            if !self.lock_acme_domain(tx, domain, owner).await? {
                break;
            }
            let expiration = native_transaction!(tx, connection, {
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*statement))
                    .bind(domain)
                    .bind(owner)
                    .fetch_optional(connection)
                    .await?
            });
            if let Some(expires_at) = expiration {
                ensure!(
                    expires_at > tunnel_pki::now(),
                    crate::WebProxyError("当前域名证书已过期，请先更换有效证书")
                );
                return Ok(());
            }
        }
        anyhow::bail!(crate::WebProxyError(
            "该域名尚无本账号可用的证书，请先配置有效证书"
        ))
    }
}
