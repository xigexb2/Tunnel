//! Web 和 TCPMUX 使用同一端口池，同号 TCP 监听只能使用一种业务协议。

use super::{PublicKind, PublicRoute, PublicRouteConfig};
use crate::{
    Backend, Database, PortScope,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Result, ensure};
use sqlx::Row;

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
"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicListenerPort {
    pub port: u16,
    pub kind: PublicKind,
    pub http3: bool,
}

impl Database {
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

    pub async fn available_web_ports(&self, owner: &str) -> Result<Vec<(u16, bool)>> {
        self.available_web_ports_for(owner, PublicKind::Http).await
    }

    pub async fn available_web_ports_for(
        &self,
        owner: &str,
        kind: PublicKind,
    ) -> Result<Vec<(u16, bool)>> {
        ensure!(
            matches!(kind, PublicKind::Http | PublicKind::Tcpmux),
            "业务协议不支持共用端口池"
        );
        let statement = self.sql(
            "SELECT p.port, CASE WHEN EXISTS (
                SELECT 1 FROM native_port_claims n WHERE n.port=p.port AND n.kind='udp'
             ) THEN 0 ELSE 1 END AS http3
             FROM ingress_port_pool p JOIN ingress_port_groups g ON g.id=p.group_id
             WHERE p.enabled=1 AND g.enabled=1
                AND (g.scope='global' OR (g.scope='account' AND g.assignee=?)
                OR (g.scope='provider' AND EXISTS (
                    SELECT 1 FROM client_owners o WHERE o.client_id=g.assignee AND o.owner=?
                )))
                AND NOT EXISTS (
                    SELECT 1 FROM native_port_claims n WHERE n.port=p.port AND n.kind='tcp'
                )
                AND NOT EXISTS (
                    SELECT 1 FROM public_web_ports w JOIN public_routes r ON r.id=w.route_id
                    WHERE w.port=p.port AND w.protocol='tcp' AND r.enabled=1 AND r.kind<>?
                )
             ORDER BY p.port",
        );
        native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(owner)
                .bind(kind.name())
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    let port = row.try_get::<i64, _>("port")?;
                    let http3 =
                        kind == PublicKind::Http && row.try_get_unchecked::<i32, _>("http3")? != 0;
                    Ok((u16::try_from(port)?, http3))
                })
                .collect()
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
        previous: Option<&PublicRouteConfig>,
    ) -> Result<()> {
        let Some(port) = config.listen_port else {
            return Ok(());
        };
        ensure!(
            self.lock_pool_port(tx, port).await?,
            "请从端口池选择监听端口"
        );
        let statement = self.sql(
            "SELECT p.enabled AS port_enabled,g.enabled AS group_enabled,g.scope,g.assignee
             FROM ingress_port_pool p JOIN ingress_port_groups g ON g.id=p.group_id WHERE p.port=?",
        );
        let (scope_permitted, enabled) = native_transaction!(tx, connection, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(i64::from(port))
                .fetch_one(connection)
                .await?;
            let scope = PortScope::parse(&row.try_get_unchecked::<String, _>("scope")?)?;
            let assignee: String = row.try_get_unchecked("assignee")?;
            (
                config
                    .members()
                    .all(|(provider, _)| scope.allows(&assignee, owner, provider)),
                row.try_get::<i64, _>("port_enabled")? != 0
                    && row.try_get::<i64, _>("group_enabled")? != 0,
            )
        });
        // 允许停用保留原引用，用于收回端口授权后的配置整理。
        let existing_reference = !config.enabled
            && previous.is_some_and(|old| {
                old.listen_port == config.listen_port
                    && old.web_http3 == config.web_http3
                    && old.members().eq(config.members())
            });
        ensure!(
            scope_permitted || existing_reference,
            "端口池未向当前路由的所有目标客户端开放该端口"
        );
        if !config.enabled {
            return Ok(());
        }
        ensure!(enabled, "该业务监听端口已停用");
        self.check_listener_kind(tx, port, config.kind).await?;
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
            !in_use,
            "监听端口的 TCP 或 HTTP/3 所需 UDP 已被原生映射占用"
        );
        Ok(())
    }

    async fn check_listener_kind(
        &self,
        tx: &mut NativeTransaction,
        port: u16,
        kind: PublicKind,
    ) -> Result<()> {
        let statement = self.sql(match self.backend {
            Backend::Sqlite => {
                "SELECT w.port FROM public_web_ports w JOIN public_routes r ON r.id=w.route_id
                 WHERE w.port=? AND w.protocol='tcp' AND r.enabled=1 AND r.kind<>? LIMIT 1"
            }
            Backend::Mysql | Backend::Postgres => {
                "SELECT w.port FROM public_web_ports w JOIN public_routes r ON r.id=w.route_id
                 WHERE w.port=? AND w.protocol='tcp' AND r.enabled=1 AND r.kind<>? LIMIT 1 FOR UPDATE"
            }
        });
        let conflict = native_transaction!(tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*statement))
                .bind(i64::from(port))
                .bind(kind.name())
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        ensure!(!conflict, "业务端口已被其他协议的路由使用");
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
        if config.listen_port.is_none() {
            return Ok(());
        }
        let statement = self.sql(
            "SELECT id FROM public_routes WHERE host=? AND owner=? AND kind=? AND route_key=? AND id<>?",
        );
        let exists = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&config.host)
                .bind(owner)
                .bind(config.kind.name())
                .bind(key)
                .bind(except_id)
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        ensure!(!exists, "该端口和域名已有同一匹配条件的路由");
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
        if let Some(port) = config.listen_port {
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
