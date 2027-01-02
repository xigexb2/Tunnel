//! Endpoint 公网入口授权租约。
//!
//! 入口路由属于公网路由表，不会写入普通客户端的 `account_routes`。
//! Server 下发快照前把目标映射登记到当前 Endpoint 控制代次，Endpoint
//! 随后使用同一 grant 和路径建立访问通道，网关据此恢复目标客户端。

use std::{collections::HashMap, sync::Arc};
use tokio::sync::{Mutex, watch};
use tunnel_protocol::endpoint_ingress::Applied;
use tunnel_protocol::endpoint_ingress::Kind as EndpointKind;
use tunnel_protocol::endpoint_port_status::Report as PortStatusReport;
use tunnel_storage::Mapping;
use uuid::Uuid;

#[derive(Clone, Eq, PartialEq)]
pub struct EndpointIngressRoute {
    pub owner: String,
    pub port: u16,
    pub mapping: Mapping,
    /// 单条业务全部监听和安全材料的摘要。换证、WAF 或安全组变化均须中止旧会话。
    pub ingress_digest: String,
    /// 入口协议类型，和端点下发的路由绑定，防止跨协议复用授权。
    pub kinds: Vec<EndpointKind>,
    /// 入口绑定的客户端与路由代次，用于访问时再次确认目标未被替换。
    pub target_client: String,
    pub route_revision: i64,
}

/// 通道仅由当前控制代次持有。删除路由时丢弃发送端，立即唤醒全部存量会话。
struct ActiveRoute {
    route: EndpointIngressRoute,
    expires: watch::Sender<i64>,
}

struct Lease {
    generation: Uuid,
    grant: Uuid,
    revision: String,
    sequence: u64,
    digest: String,
    expires_at: i64,
    routes: HashMap<String, ActiveRoute>,
    last_status: Option<(
        tunnel_protocol::endpoint_ingress::AppliedStatus,
        Option<String>,
    )>,
}

/// 仅保存当前已认证控制代次的入口授权，重连或换代时原子替换。
#[derive(Clone, Default)]
pub struct EndpointIngressLeases {
    leases: Arc<Mutex<HashMap<String, Lease>>>,
}

impl EndpointIngressLeases {
    pub async fn replace(
        &self,
        endpoint: &str,
        generation: Uuid,
        grant: Uuid,
        revision: String,
        sequence: u64,
        digest: String,
        expires_at: i64,
        routes: impl IntoIterator<Item = (String, EndpointIngressRoute)>,
    ) {
        let mut leases = self.leases.lock().await;
        let now = tunnel_pki::now();
        let mut previous = leases
            .remove(endpoint)
            .filter(|old| old.generation == generation && old.expires_at > now && expires_at > now);
        let last_status = previous
            .as_mut()
            .filter(|old| old.grant == grant && old.revision == revision)
            .and_then(|old| old.last_status.take());
        let routes = routes
            .into_iter()
            .map(|(path, route)| {
                // 只有同控制代次且业务内容完全一致时，才能给已建立的连接续期。
                // 每次变更或删除都关闭旧通道，随后恢复原配置也无法复活旧会话。
                let prior = previous.as_mut().and_then(|old| old.routes.remove(&path));
                let expires = match prior {
                    Some(active) if active.route == route => {
                        active.expires.send_replace(expires_at);
                        active.expires
                    }
                    _ => watch::channel(expires_at).0,
                };
                (path, ActiveRoute { route, expires })
            })
            .collect();
        leases.insert(
            endpoint.to_owned(),
            Lease {
                generation,
                grant,
                revision,
                sequence,
                digest,
                expires_at,
                routes,
                last_status,
            },
        );
    }

    /// 仅接受当前控制代次和当前快照产生的回执，旧连接回执直接丢弃。
    pub async fn record_applied(
        &self,
        endpoint: &str,
        generation: Uuid,
        applied: &Applied,
    ) -> Option<bool> {
        let mut leases = self.leases.lock().await;
        let lease = leases.get_mut(endpoint).filter(|lease| {
            lease.generation == generation
                && lease.grant == applied.grant
                && lease.revision == applied.revision
                && applied.sequence == lease.sequence
                && applied.digest == lease.digest
                && lease.expires_at > tunnel_pki::now()
        })?;
        // 正常续租不重复生成审计记录，状态变化或新配置仍须留痕。
        let status = (applied.status, applied.reason.clone());
        let changed = lease.last_status.as_ref() != Some(&status);
        lease.last_status = Some(status);
        Some(changed)
    }

    /// 端口状态必须来自当前控制代次和当前入口快照，避免旧租约伪造 Used/Occupied。
    pub async fn accepts_port_status(
        &self,
        endpoint: &str,
        generation: Uuid,
        report: &mut PortStatusReport,
    ) -> bool {
        let leases = self.leases.lock().await;
        let Some(lease) = leases.get(endpoint) else {
            return false;
        };
        let remaining = lease.expires_at.saturating_sub(tunnel_pki::now());
        if lease.generation != generation
            || lease.revision != report.revision
            || lease.sequence != report.sequence
            || lease.digest != report.digest
            || remaining <= 0
            || report.validate().is_err()
        {
            return false;
        }
        report.lease_seconds = report.lease_seconds.min(remaining.min(255) as u8);
        report.entries.iter().all(|entry| {
            use tunnel_protocol::endpoint_port_status::{Protocol, Usage};
            let transport = match entry.protocol {
                Protocol::Tcp => "tcp",
                Protocol::Udp => "udp",
            };
            matches!(entry.usage, Usage::Used | Usage::Occupied)
                && lease.routes.values().any(|active| {
                    let route = &active.route;
                    route.port == entry.port
                        && route.kinds.iter().any(|kind| {
                            tunnel_protocol::endpoint_ingress::listener_transport(*kind)
                                == transport
                        })
                })
        })
    }

    /// 在同一把锁内验证新连接的最新授权并订阅单条业务，避免校验与订阅之间漏掉撤销。
    pub async fn resolve(
        &self,
        endpoint: &str,
        generation: Uuid,
        grant: Uuid,
        path: &str,
    ) -> Option<(EndpointIngressRoute, watch::Receiver<i64>)> {
        let leases = self.leases.lock().await;
        let lease = leases.get(endpoint).filter(|lease| {
            lease.generation == generation
                && lease.grant == grant
                && lease.expires_at > tunnel_pki::now()
        })?;
        let active = lease.routes.get(path)?;
        Some((active.route.clone(), active.expires.subscribe()))
    }

    pub async fn clear_generation(&self, endpoint: &str, generation: Uuid) {
        let mut leases = self.leases.lock().await;
        if leases
            .get(endpoint)
            .is_some_and(|lease| lease.generation == generation)
        {
            leases.remove(endpoint);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EndpointIngressLeases, EndpointIngressRoute};
    use tunnel_protocol::endpoint_port_status::Report;
    use uuid::Uuid;

    #[tokio::test]
    async fn accepts_only_current_port_status_revision() {
        let leases = EndpointIngressLeases::default();
        let endpoint = "endpoint-a";
        let generation = Uuid::new_v4();
        let grant = Uuid::new_v4();
        leases
            .replace(
                endpoint,
                generation,
                grant,
                "revision-a".into(),
                1,
                "a".repeat(64),
                tunnel_pki::now() + 30,
                std::iter::empty::<(String, EndpointIngressRoute)>(),
            )
            .await;
        let mut report = Report {
            sequence: 1,
            digest: "a".repeat(64),
            revision: "revision-a".into(),
            lease_seconds: 30,
            entries: Vec::new(),
        };
        assert!(
            leases
                .accepts_port_status(endpoint, generation, &mut report)
                .await
        );
        let mut wrong = Report {
            revision: "revision-b".into(),
            ..report
        };
        assert!(
            !leases
                .accepts_port_status(endpoint, generation, &mut wrong)
                .await
        );
    }
}
