//! 业务路由共享端口池，独占映射与共享入口在同一个写事务中互斥。

use super::{PublicKind, PublicRoute, PublicRouteConfig};
use crate::{
    Backend, Database, PortScope,
    repository::{NativeTransaction, native_read, native_transaction},
    resources::decode_endpoint_ids,
};
use anyhow::{Context, Result, ensure};
use sqlx::Row;

/// 向管理端传递可公开的业务路由冲突原因。
#[derive(Debug)]
pub struct PublicRouteConflict(pub &'static str);

impl std::fmt::Display for PublicRouteConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for PublicRouteConflict {}

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS public_web_ports (
    route_id VARCHAR(36) NOT NULL,
    protocol VARCHAR(3) NOT NULL CHECK(protocol IN ('tcp','udp')),
    port BIGINT NOT NULL,
    PRIMARY KEY(route_id,protocol),
    FOREIGN KEY(route_id) REFERENCES public_routes(id) ON DELETE CASCADE,
    FOREIGN KEY(port) REFERENCES ingress_port_pool(port)
);
CREATE INDEX public_web_ports_port ON public_web_ports(port,protocol);
CREATE TABLE IF NOT EXISTS public_web_port_grants (
    port BIGINT NOT NULL, owner VARCHAR(40) NOT NULL,
    PRIMARY KEY(port,owner),
    FOREIGN KEY(port) REFERENCES ingress_port_pool(port) ON DELETE CASCADE,
    FOREIGN KEY(owner) REFERENCES accounts(username) ON DELETE CASCADE
);
"#;

// 只为升级时已经共用 Web 入口的账号补充授权，不改变端口组及原生映射的权限。
const WEB_ACCESS: &str = "SELECT p.enabled AS port_enabled,g.enabled AS group_enabled,
    g.endpoint_id,
    CASE WHEN w.owner IS NULL THEN g.scope ELSE 'account' END AS scope,
    COALESCE(w.owner,g.assignee) AS assignee
    FROM ingress_port_pool p JOIN ingress_port_groups g ON g.id=p.group_id
    LEFT JOIN public_web_port_grants w ON w.port=p.port AND w.owner=?
    WHERE p.port=?";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicListenerPort {
    pub port: u16,
    pub kind: PublicKind,
    pub http3: bool,
}

impl Database {
    /// 监听恢复和状态查询都须确认全部目标授权，端口组可能在路由创建后收窄范围。
    pub(super) fn route_grant_condition(&self) -> String {
        // 两类目标列表互斥，普通路由的主目标另存于 provider 列。
        let members = match self.backend {
            Backend::Sqlite => {
                "NOT EXISTS (
                SELECT 1 FROM json_each(COALESCE(json_extract(r.settings,'$.targets'),
                    json_extract(r.settings,'$.backends'),'[]')) member
                WHERE json_extract(member.value,'$.provider')<>g.assignee)"
            }
            Backend::Postgres => {
                "NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements(COALESCE(CAST(r.settings AS jsonb)->'targets',
                    CAST(r.settings AS jsonb)->'backends','[]'::jsonb)) member
                WHERE member->>'provider'<>g.assignee)"
            }
            Backend::Mysql => {
                "JSON_CONTAINS(JSON_ARRAY(g.assignee),
                COALESCE(JSON_EXTRACT(r.settings,'$.targets[*].provider'),
                    JSON_EXTRACT(r.settings,'$.backends[*].provider'),JSON_ARRAY()))=1"
            }
        };
        format!(
            "pool.enabled=1 AND g.enabled=1 AND (g.scope='global'
            OR (g.scope='account' AND g.assignee=r.owner)
            OR EXISTS (SELECT 1 FROM public_web_port_grants granted
                       WHERE granted.port=pool.port AND granted.owner=r.owner)
            OR (g.scope='provider' AND g.assignee=r.provider AND {members}))"
        )
    }

    pub async fn active_web_port_routes(
        &self,
        after: &str,
        group: Option<&str>,
    ) -> Result<Vec<PublicRoute>> {
        let statement = self.sql(
            "SELECT r.id,r.owner,r.revision,r.settings,r.password_hash FROM public_routes r
             JOIN public_web_ports w ON w.route_id=r.id AND w.protocol='tcp'
             JOIN ingress_port_pool p ON p.port=w.port
             WHERE r.id>? AND r.enabled=1 AND (?='' OR p.group_id=?) ORDER BY r.id LIMIT 128",
        );
        let group = group.unwrap_or_default();
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(after)
                .bind(group)
                .bind(group)
                .fetch_all(pool)
                .await?
        }))
    }

    pub async fn available_web_ports(
        &self,
        owner: &str,
        ingress_endpoints: &[String],
    ) -> Result<Vec<(u16, bool)>> {
        if ingress_endpoints.is_empty() {
            return self.available_web_ports_for_endpoint(owner, None).await;
        }
        let mut common = self
            .available_web_ports_for_endpoint(owner, Some(&ingress_endpoints[0]))
            .await?;
        for endpoint in &ingress_endpoints[1..] {
            let next = self
                .available_web_ports_for_endpoint(owner, Some(endpoint))
                .await?;
            common.retain(|row| {
                next.iter()
                    .any(|candidate| candidate.0 == row.0 && (!row.1 || candidate.1))
            });
        }
        Ok(common)
    }

    async fn available_web_ports_for_endpoint(
        &self,
        owner: &str,
        ingress_endpoint: Option<&str>,
    ) -> Result<Vec<(u16, bool)>> {
        let statement = self.sql(
            "SELECT p.port, CASE WHEN EXISTS (
                SELECT 1 FROM native_port_claims n WHERE n.port=p.port AND n.kind='udp'
             ) THEN 0 ELSE 1 END AS http3
             FROM ingress_port_pool p JOIN ingress_port_groups g ON g.id=p.group_id
            WHERE p.enabled=1 AND g.enabled=1
                AND ((? IS NULL AND COALESCE(g.endpoint_id,'') = '')
                     OR (? IS NOT NULL AND (g.endpoint_id=? OR g.endpoint_id LIKE ? ESCAPE '!')))
                AND (g.scope='global' OR (g.scope='account' AND g.assignee=?)
                OR EXISTS (SELECT 1 FROM public_web_port_grants w WHERE w.port=p.port AND w.owner=?)
                OR (g.scope='provider' AND EXISTS (
                    SELECT 1 FROM client_owners o WHERE o.client_id=g.assignee AND o.owner=?
                )))
                AND NOT EXISTS (
                    SELECT 1 FROM native_port_claims n WHERE n.port=p.port AND n.kind='tcp'
                )
             ORDER BY p.port",
        );
        let endpoint_pattern = ingress_endpoint.map(|endpoint| {
            format!(
                "%\"{}\"%",
                endpoint
                    .replace('!', "!!")
                    .replace('%', "!%")
                    .replace('_', "!_")
            )
        });
        native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(ingress_endpoint)
                .bind(ingress_endpoint)
                .bind(ingress_endpoint)
                .bind(endpoint_pattern)
                .bind(owner)
                .bind(owner)
                .bind(owner)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    let port = row.try_get::<i64, _>("port")?;
                    let http3 = row.try_get_unchecked::<i32, _>("http3")? != 0;
                    Ok((u16::try_from(port)?, http3))
                })
                .collect()
        })
    }

    /// 入口运行校验和编辑表单按同一份授权判定，额外账号同样受端口及端口组启停约束。
    pub(crate) async fn web_port_access(
        &self,
        owner: &str,
        port: u16,
    ) -> Result<Option<(PortScope, String, bool, Vec<String>)>> {
        let statement = self.sql(WEB_ACCESS);
        native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(i64::from(port))
                .fetch_optional(pool)
                .await?;
            row.map(|row| {
                Ok((
                    PortScope::parse(&row.try_get_unchecked::<String, _>("scope")?)?,
                    row.try_get_unchecked("assignee")?,
                    row.try_get::<i64, _>("port_enabled")? != 0
                        && row.try_get::<i64, _>("group_enabled")? != 0,
                    decode_endpoint_ids(row.try_get("endpoint_id")?),
                ))
            })
            .transpose()
        })
    }

    /// 原生映射和业务路由先锁住同一端口池记录，避免跨进程抢占。
    pub(crate) async fn lock_pool_port(
        &self,
        tx: &mut NativeTransaction,
        port: u16,
    ) -> Result<bool> {
        let statement = self.sql(match self.backend {
            Backend::Sqlite => "SELECT port FROM ingress_port_pool WHERE port=?",
            Backend::Mysql | Backend::Postgres => {
                "SELECT port FROM ingress_port_pool WHERE port=? FOR UPDATE"
            }
        });
        Ok(native_transaction!(tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*statement))
                .bind(i64::from(port))
                .fetch_optional(connection)
                .await?
                .is_some()
        }))
    }

    pub(super) async fn validate_web_port(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        config: &PublicRouteConfig,
        previous: Option<&PublicRoute>,
    ) -> Result<()> {
        let port = config.listener_port().context("路由缺少业务监听端口")?;
        ensure!(
            self.lock_pool_port(tx, port).await?,
            "请从端口池选择监听端口"
        );
        let statement = self.sql(WEB_ACCESS);
        let (scope_permitted, enabled, endpoint_matches) = native_transaction!(tx, connection, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(i64::from(port))
                .fetch_one(connection)
                .await?;
            let scope = PortScope::parse(&row.try_get_unchecked::<String, _>("scope")?)?;
            let assignee: String = row.try_get_unchecked("assignee")?;
            let endpoint_ids = decode_endpoint_ids(row.try_get("endpoint_id")?);
            let selected_endpoints = if config.ingress_endpoints.is_empty() {
                config.ingress_endpoint.iter().cloned().collect::<Vec<_>>()
            } else {
                config.ingress_endpoints.clone()
            };
            let endpoint_matches = if selected_endpoints.is_empty() {
                endpoint_ids.is_empty()
            } else {
                selected_endpoints
                    .iter()
                    .all(|endpoint| endpoint_ids.iter().any(|value| value == endpoint))
            };
            (
                config
                    .members()
                    .all(|(provider, _)| scope.allows(&assignee, owner, provider)),
                row.try_get::<i64, _>("port_enabled")? != 0
                    && row.try_get::<i64, _>("group_enabled")? != 0,
                endpoint_matches,
            )
        });
        // 允许停用保留原引用，用于收回端口授权后的配置整理。
        let existing_reference = !config.enabled
            && previous.is_some_and(|old| {
                old.config.listener_port() == Some(port)
                    && old.config.web_http3 == config.web_http3
                    && old.config.members().eq(config.members())
            });
        ensure!(
            (scope_permitted && endpoint_matches) || existing_reference,
            "端口池未向当前路由的所有目标客户端或入口端点开放该端口"
        );
        if !config.enabled {
            return Ok(());
        }
        ensure!(enabled, "该业务监听端口已停用");
        if config.ingress_endpoints.is_empty() && config.ingress_endpoint.is_none() {
            self.check_tls_share(tx, port, config, previous.map_or("", |old| &old.id))
                .await?;
        }
        let occupied = self.sql(match self.backend {
            Backend::Sqlite => {
                "SELECT port FROM native_port_claims WHERE port=? AND (kind='tcp' OR ?=1) LIMIT 1"
            }
            Backend::Mysql | Backend::Postgres => {
                "SELECT port FROM native_port_claims WHERE port=? AND (kind='tcp' OR ?=1) LIMIT 1 FOR UPDATE"
            }
        });
        let in_use = native_transaction!(tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*occupied))
                .bind(i64::from(port))
                .bind(i64::from(config.web_http3))
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        ensure!(
            !config.ingress_endpoints.is_empty() || config.ingress_endpoint.is_some() || !in_use,
            PublicRouteConflict("监听端口的 TCP 或 HTTP/3 所需 UDP 已被原生映射占用")
        );
        Ok(())
    }

    pub(super) async fn check_web_route_key(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        config: &PublicRouteConfig,
        key: &str,
        except_id: &str,
    ) -> Result<()> {
        let alternate = if config.kind == PublicKind::Http
            && config.enabled
            && (!config.web_tls || config.force_https)
        {
            super::routes::listener_route_key(config, !config.web_tls)?
        } else {
            String::new()
        };
        let statement = self.sql(
            "SELECT route_key,settings,enabled FROM public_routes
             WHERE host=? AND owner=? AND kind=? AND route_key IN (?,?) AND id<>?",
        );
        native_transaction!(tx, connection, {
            let routes = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&config.host)
                .bind(owner)
                .bind(config.kind.name())
                .bind(key)
                .bind(&alternate)
                .bind(except_id)
                .fetch_all(connection)
                .await?;
            for row in routes {
                ensure!(
                    row.try_get_unchecked::<String, _>("route_key")? != key,
                    PublicRouteConflict("该端口和域名已有同一匹配条件的路由")
                );
                if row.try_get::<i64, _>("enabled")? != 0 {
                    let settings: String = row.try_get_unchecked("settings")?;
                    let other = super::settings::decode(&settings)?;
                    ensure!(
                        !config.force_https && !other.force_https,
                        PublicRouteConflict(
                            "同一匹配条件的 HTTP 路由与强制 HTTPS 跳转不能同时启用"
                        )
                    );
                }
            }
        });
        Ok(())
    }

    pub(super) async fn save_web_port(
        &self,
        tx: &mut NativeTransaction,
        route: &str,
        config: &PublicRouteConfig,
    ) -> Result<()> {
        let delete = self.sql("DELETE FROM public_web_ports WHERE route_id=?");
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(route)
                .execute(connection)
                .await?;
        });
        if let Some(port) = config.listener_port() {
            let insert =
                self.sql("INSERT INTO public_web_ports(route_id,protocol,port) VALUES(?,?,?)");
            for protocol in ["tcp", "udp"]
                .iter()
                .take(1 + usize::from(config.web_http3))
            {
                native_transaction!(tx, connection, {
                    sqlx::query(sqlx::AssertSqlSafe(&*insert))
                        .bind(route)
                        .bind(*protocol)
                        .bind(i64::from(port))
                        .execute(connection)
                        .await?;
                });
            }
        }
        Ok(())
    }
}
