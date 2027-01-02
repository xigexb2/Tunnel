//! Endpoint 公网入口授权租约。
//!
//! 入口路由属于公网路由表，不会写入普通客户端的 `account_routes`。
//! Server 下发快照前把目标映射登记到当前 Endpoint 控制代次，Endpoint
//! 随后使用同一 grant 和路径建立访问通道，网关据此恢复目标客户端。

use std::{collections::HashMap, sync::Arc};
use tokio::sync::Mutex;
use tunnel_protocol::endpoint_ingress::Applied;
use tunnel_protocol::endpoint_ingress::Kind as EndpointKind;
use tunnel_protocol::endpoint_port_status::Report as PortStatusReport;
use tunnel_storage::Mapping;
use uuid::Uuid;

#[derive(Clone)]
pub struct EndpointIngressRoute {
    pub owner: String,
    pub mapping: Mapping,
    pub expires_at: i64,
    /// 入口协议类型，和端点下发的路由绑定，防止跨协议复用授权。
    pub kinds: Vec<EndpointKind>,
    /// 入口绑定的客户端与路由代次，用于访问时再次确认目标未被替换。
    pub target_client: String,
    pub route_revision: i64,
}

struct Lease {
    generation: Uuid,
    grant: Uuid,
    revision: String,
    sequence: u64,
    digest: String,
    expires_at: i64,
    routes: HashMap<String, EndpointIngressRoute>,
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
        self.leases.lock().await.insert(
            endpoint.to_owned(),
            Lease {
                generation,
                grant,
                revision,
                sequence,
                digest,
                expires_at,
                routes: routes.into_iter().collect(),
            },
        );
    }

    /// 仅接受当前控制代次和当前快照产生的回执，旧连接回执直接丢弃。
    pub async fn accepts_applied(
        &self,
        endpoint: &str,
        generation: Uuid,
        applied: &Applied,
    ) -> bool {
        let leases = self.leases.lock().await;
        leases.get(endpoint).is_some_and(|lease| {
            lease.generation == generation
                && lease.grant == applied.grant
                && lease.revision == applied.revision
                && (applied.sequence == 0 || applied.sequence == lease.sequence)
                && (applied.digest.is_empty() || applied.digest == lease.digest)
                && lease.expires_at > tunnel_pki::now()
        })
    }

    /// 端口状态必须来自当前控制代次和当前入口快照，避免旧租约伪造 Used/Occupied。
    pub async fn accepts_port_status(
        &self,
        endpoint: &str,
        generation: Uuid,
        report: &PortStatusReport,
    ) -> bool {
        let leases = self.leases.lock().await;
        leases.get(endpoint).is_some_and(|lease| {
            lease.generation == generation
                && lease.revision == report.revision
                && lease.expires_at > tunnel_pki::now()
        })
    }

    pub async fn resolve(
        &self,
        endpoint: &str,
        generation: Uuid,
        grant: Uuid,
        path: &str,
    ) -> Option<EndpointIngressRoute> {
        let leases = self.leases.lock().await;
        let lease = leases.get(endpoint).filter(|lease| {
            lease.generation == generation
                && lease.grant == grant
                && lease.expires_at > tunnel_pki::now()
        })?;
        lease.routes.get(path).cloned()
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
                "digest-a".into(),
                tunnel_pki::now() + 30,
                std::iter::empty::<(String, EndpointIngressRoute)>(),
            )
            .await;
        let report = Report {
            revision: "revision-a".into(),
            lease_seconds: 30,
            entries: Vec::new(),
        };
        assert!(
            leases
                .accepts_port_status(endpoint, generation, &report)
                .await
        );
        let wrong = Report {
            revision: "revision-b".into(),
            ..report
        };
        assert!(
            !leases
                .accepts_port_status(endpoint, generation, &wrong)
                .await
        );
    }
}
