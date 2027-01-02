//! 根据端口组归属核对端点候选端口和同一监听器上的业务冲突。

use super::{Database, NativeTransaction, PublicRouteConfig, PublicRouteConflict};
use crate::{
    public_ingress::settings,
    repository::{native_read, native_transaction},
    resources::decode_endpoint_ids,
};
use anyhow::{Result, ensure};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use tunnel_protocol::{endpoint_ingress::MAX_ROUTES, endpoint_port_status::Protocol};

impl Database {
    /// 使用端口池的同一次读取筛选所选节点的交集，避免对每个节点反复查库。
    pub async fn available_web_ports(
        &self,
        owner: &str,
        endpoints: &[String],
        except_id: Option<&str>,
    ) -> Result<Vec<(u16, bool, bool)>> {
        let statement = self.sql(
            "SELECT p.port,g.endpoint_id, CASE WHEN EXISTS (
                SELECT 1 FROM native_port_claims n WHERE n.port=p.port AND n.kind='udp'
             ) THEN 0 ELSE 1 END AS udp
             FROM ingress_port_pool p JOIN ingress_port_groups g ON g.id=p.group_id
             WHERE p.enabled=1 AND g.enabled=1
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
        let mut claimed = HashSet::new();
        if !endpoints.is_empty() {
            for route in self.public_routes(owner).await? {
                let config = route.config;
                if !config.enabled
                    || Some(route.id.as_str()) == except_id
                    || !config
                        .ingress_endpoints
                        .iter()
                        .any(|id| endpoints.contains(id))
                {
                    continue;
                }
                if let Some(port) = config.listener_port() {
                    for protocol in config.listener_protocols() {
                        claimed.insert((port, *protocol));
                    }
                }
            }
        }
        native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(owner)
                .bind(owner)
                .fetch_all(pool)
                .await?;
            let mut result = Vec::with_capacity(rows.len());
            for row in rows {
                let ids = decode_endpoint_ids(row.try_get_unchecked("endpoint_id")?);
                if endpoints.is_empty() != ids.is_empty()
                    || !endpoints.iter().all(|id| ids.contains(id))
                {
                    continue;
                }
                let port = u16::try_from(row.try_get::<i64, _>("port")?)?;
                let tcp = !claimed.contains(&(port, Protocol::Tcp));
                let udp = !claimed.contains(&(port, Protocol::Udp))
                    && row.try_get_unchecked::<i32, _>("udp")? != 0;
                if tcp || udp {
                    result.push((port, tcp, udp));
                }
            }
            Ok(result)
        })
    }

    /// 写事务已持有账号和端口池锁。每个端点独立限制监听容量和同协议端口。
    pub(super) async fn check_endpoint_listeners(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        config: &PublicRouteConfig,
        except_id: &str,
    ) -> Result<()> {
        let devices = self.sql(
            "SELECT n.id,n.enabled FROM ingress_endpoint_nodes n
             JOIN client_owners o ON o.client_id=n.id WHERE o.owner=?",
        );
        let routes =
            self.sql("SELECT settings FROM public_routes WHERE owner=? AND enabled=1 AND id<>?");
        let mut selected: HashMap<_, _> = config
            .ingress_endpoints
            .iter()
            .map(|id| (id.as_str(), config.listener_protocols().len()))
            .collect();
        native_transaction!(tx, connection, {
            let devices = sqlx::query(sqlx::AssertSqlSafe(&*devices))
                .bind(owner)
                .fetch_all(&mut *connection)
                .await?;
            let mut enabled = HashSet::new();
            for row in devices {
                let id: String = row.try_get_unchecked("id")?;
                ensure!(
                    id != config.provider,
                    crate::WebProxyError("端点不能作为目标客户端")
                );
                if row.try_get::<i64, _>("enabled")? != 0 {
                    enabled.insert(id);
                }
            }
            ensure!(
                selected.keys().all(|id| enabled.contains(*id)),
                crate::WebProxyError("所选端点不存在或已停用")
            );
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*routes))
                .bind(owner)
                .bind(except_id)
                .fetch_all(connection)
                .await?;
            for row in rows {
                let settings: String = row.try_get_unchecked("settings")?;
                let other = settings::decode(&settings)?;
                for id in &other.ingress_endpoints {
                    let Some(count) = selected.get_mut(id.as_str()) else {
                        continue;
                    };
                    let protocols = other.listener_protocols();
                    *count += protocols.len();
                    ensure!(
                        *count <= MAX_ROUTES,
                        PublicRouteConflict("所选端点的监听数量已达上限")
                    );
                    ensure!(
                        config.listener_port() != other.listener_port()
                            || config
                                .listener_protocols()
                                .iter()
                                .all(|p| !protocols.contains(p)),
                        PublicRouteConflict("所选端点的同协议端口已分配给其他业务")
                    );
                }
            }
        });
        Ok(())
    }
}
