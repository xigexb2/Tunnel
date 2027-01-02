//! 集中校验访问者业务转发与 XTCP 协调使用的映射授权。

use anyhow::Result;
use std::net::SocketAddr;

pub(crate) mod security;
use tunnel_protocol::{Kind, PrivateKind, Request, managed_visitors};
use tunnel_session::{
    ActiveLinkKind, ActiveLinkMetadata, EndpointIngressLeases, State, VisitorLife,
};
use tunnel_storage::{Client, Mapping, PublicRoute, SecurityProtocol};
use uuid::Uuid;

pub(super) struct VisitRequest {
    pub(super) kind: managed_visitors::Kind,
    pub(super) grant: Uuid,
    pub(super) peer: Option<SocketAddr>,
}

pub(super) struct VisitAuthorization {
    pub(super) mapping: Mapping,
    pub(super) owner: String,
    pub(super) grant_expiry: Option<i64>,
    pub(super) managed_life: VisitLife,
    pub(super) security_rule: Option<String>,
}

/// 只有在当前端点控制代次上通过专属入口授权后，才信任其观察到的公网来源。
#[derive(Clone, Copy)]
pub(super) struct EndpointOrigin {
    pub(super) generation: Uuid,
    pub(super) revision: i64,
    pub(super) peer: SocketAddr,
    port: u16,
    protocol: SecurityProtocol,
}

pub(super) enum VisitLife {
    Client(VisitorLife),
    Endpoint {
        origin: EndpointOrigin,
        leases: EndpointIngressLeases,
        device: String,
        grant: Uuid,
        wire_path: String,
        expires_at: i64,
    },
}

impl VisitLife {
    pub(super) fn endpoint(&self) -> Option<EndpointOrigin> {
        match self {
            Self::Client(_) => None,
            Self::Endpoint { origin, .. } => Some(*origin),
        }
    }

    pub(super) fn business_addresses(
        &self,
        peer: Option<SocketAddr>,
    ) -> Option<(SocketAddr, SocketAddr)> {
        match self {
            Self::Client(life) => life.business_addresses(peer),
            Self::Endpoint { origin, .. } => {
                let listen = SocketAddr::from(([0, 0, 0, 0], origin.port));
                Some((origin.peer, listen))
            }
        }
    }

    pub(super) async fn cancelled(self) {
        match self {
            Self::Client(life) => life.cancelled().await,
            Self::Endpoint {
                origin,
                leases,
                device,
                grant,
                wire_path,
                mut expires_at,
            } => loop {
                // 同内容续租只延长有效期。换代、撤销或业务版本变化时中止旧会话。
                let remaining = expires_at.saturating_sub(tunnel_pki::now()).clamp(0, 3);
                tokio::time::sleep(std::time::Duration::from_secs(remaining as u64)).await;
                let Some(route) = leases
                    .resolve(&device, origin.generation, grant, &wire_path)
                    .await
                else {
                    return;
                };
                if route.route_revision != origin.revision || route.expires_at <= tunnel_pki::now()
                {
                    return;
                }
                expires_at = route.expires_at;
            },
        }
    }
}

impl VisitRequest {
    pub(super) fn from_wire(request: Request) -> Option<Self> {
        let (kind, grant, peer) = match request {
            Request::VisitManaged { kind, grant } => (kind, grant, None),
            Request::VisitManagedSource { kind, grant, peer } => (kind, grant, Some(peer)),
            _ => return None,
        };
        Some(Self { kind, grant, peer })
    }

    pub(super) const fn transport(&self) -> Kind {
        use managed_visitors::Kind::{Stcp, Sudp, Tcp, Udp, Xtcp};
        match self.kind {
            Tcp | Stcp | Xtcp => Kind::Tcp,
            Udp | Sudp => Kind::Udp,
        }
    }

    fn name(&self) -> &'static str {
        match self.kind {
            managed_visitors::Kind::Tcp => "tcp",
            managed_visitors::Kind::Udp => "udp",
            managed_visitors::Kind::Stcp => "stcp",
            managed_visitors::Kind::Sudp => "sudp",
            managed_visitors::Kind::Xtcp => "xtcp",
        }
    }

    fn protocol(&self) -> SecurityProtocol {
        use managed_visitors::Kind::{Stcp, Sudp, Tcp, Udp, Xtcp};
        match self.kind {
            Tcp => SecurityProtocol::from(Kind::Tcp),
            Udp => SecurityProtocol::from(Kind::Udp),
            Stcp => SecurityProtocol::from(PrivateKind::Stcp),
            Sudp => SecurityProtocol::from(PrivateKind::Sudp),
            Xtcp => SecurityProtocol::from(PrivateKind::Xtcp),
        }
    }
}

/// 调用方持有映射读锁，并在释放前订阅映射及授权撤销。
pub(super) async fn authorize_visit(
    state: &State,
    (device, certificate): (&Client, &str),
    path: &str,
    request: &VisitRequest,
    source: SocketAddr,
    local_port: u16,
) -> Result<Result<VisitAuthorization, &'static str>> {
    const DENIED: &str = "映射不存在、已停用或未授权";
    let endpoint_generation = state
        .controls
        .lock()
        .await
        .get(&device.id)
        .filter(|control| {
            !control.managed && !control.commands.is_closed() && control.certificate == certificate
        })
        .map(|control| control.generation);
    let endpoint_route = match endpoint_generation {
        Some(generation) => state
            .endpoint_ingress
            .resolve(&device.id, generation, request.grant, path)
            .await
            .map(|route| (generation, route)),
        None => None,
    };
    let (managed_life, mapping, owner, grant_expiry) =
        if let Some((generation, route)) = endpoint_route {
            use managed_visitors::Kind::{Tcp, Udp, Xtcp};
            let Some(peer) = request.peer.filter(|peer| {
                managed_visitors::valid_listener(*peer) && !peer.ip().is_unspecified()
            }) else {
                return Ok(Err(DENIED));
            };
            let Some(route_id) = PublicRoute::runtime_id(&route.mapping.path) else {
                return Ok(Err(DENIED));
            };
            if !matches!(request.kind, Tcp | Udp | Xtcp)
                || !route
                    .kinds
                    .iter()
                    .copied()
                    .any(|kind| endpoint_transport(kind) == request.transport())
                || route.target_client != route.mapping.provider
                || !route.mapping.enabled
                || !state.db.endpoint_is_enabled(&device.id).await?
            {
                return Ok(Err(DENIED));
            }
            let Some(current) =
                state
                    .db
                    .public_route(&route.owner, route_id)
                    .await?
                    .filter(|current| {
                        current.config.enabled
                            && current.revision == route.route_revision
                            && current.config.provider == route.target_client
                            && current.config.ingress_endpoints.contains(&device.id)
                    })
            else {
                return Ok(Err(DENIED));
            };
            let Some(port) = current.config.listener_port() else {
                return Ok(Err(DENIED));
            };
            use tunnel_protocol::endpoint_ingress::Kind as Ingress;
            let protocol = match current.config.endpoint_protocol {
                Some(Ingress::Tcp | Ingress::Tls) => SecurityProtocol::Tcp,
                Some(Ingress::Udp | Ingress::TlsUdp | Ingress::Quic) => SecurityProtocol::Udp,
                Some(Ingress::Http | Ingress::Ws) => SecurityProtocol::Http,
                Some(Ingress::Https | Ingress::Wss | Ingress::Http3) => SecurityProtocol::Https,
                None if current.config.web_tls => SecurityProtocol::Https,
                None => current.config.kind.into(),
            };
            let origin = EndpointOrigin {
                generation,
                revision: route.route_revision,
                peer,
                port,
                protocol,
            };
            (
                VisitLife::Endpoint {
                    origin,
                    leases: state.endpoint_ingress.clone(),
                    device: device.id.clone(),
                    grant: request.grant,
                    wire_path: path.to_owned(),
                    expires_at: route.expires_at,
                },
                route.mapping,
                route.owner,
                None,
            )
        } else {
            let Some(managed_life) = state
                .managed_visit(&device.id, certificate, path, request.kind, request.grant)
                .await
            else {
                return Ok(Err(DENIED));
            };
            let Some((mapping, owner, grant_expiry)) = state
                .db
                .find_mapping(path, &device.id, request.name(), tunnel_pki::now())
                .await?
            else {
                return Ok(Err(DENIED));
            };
            (
                VisitLife::Client(managed_life),
                mapping,
                owner,
                grant_expiry,
            )
        };
    let endpoint = managed_life.endpoint();
    let (source, protocol, local_port) = endpoint
        .map_or((source, request.protocol(), local_port), |origin| {
            (origin.peer, origin.protocol, origin.port)
        });
    let policy = if endpoint.is_some() {
        state
            .db
            .route_access_for_endpoint(&owner, &mapping.path, &device.id)
            .await?
    } else {
        state.db.route_access(&owner, &mapping.path).await?
    };
    let decision = policy
        .as_ref()
        .map(|access| access.inspect_for(source.ip(), Some(protocol), Some(local_port)));
    let (allowed, rule) = security::record(
        decision.as_ref(),
        source,
        protocol,
        local_port,
        &mapping.label,
        &device.label,
    );
    if !allowed {
        let kind = match request.kind {
            managed_visitors::Kind::Tcp => ActiveLinkKind::NativeTcp,
            managed_visitors::Kind::Udp => ActiveLinkKind::NativeUdp,
            managed_visitors::Kind::Stcp => ActiveLinkKind::Stcp,
            managed_visitors::Kind::Sudp => ActiveLinkKind::Sudp,
            managed_visitors::Kind::Xtcp => ActiveLinkKind::XtcpRelay,
        };
        state.active_links.record_blocked(
            ActiveLinkMetadata {
                owner: owner.clone(),
                path: mapping.path.clone(),
                kind,
                transport: None,
                peer: Some(source),
                provider: Some(mapping.provider.clone()),
                visitor: Some(device.id.clone()),
                target: Some(mapping.target.clone()),
                security_rule: None,
                public_route: endpoint.is_some(),
                endpoint_id: endpoint.map(|_| device.id.clone()),
                endpoint_path: endpoint.map(|_| mapping.path.clone()),
                can_limit: true,
            },
            rule.map(|index| format!("index:{index}")),
        );
        return Ok(Err("来源地址不在安全组允许范围内"));
    }
    Ok(Ok(VisitAuthorization {
        mapping,
        owner,
        grant_expiry,
        managed_life,
        security_rule: rule.map(|index| format!("index:{index}")),
    }))
}

fn endpoint_transport(kind: tunnel_protocol::endpoint_ingress::Kind) -> Kind {
    match kind {
        tunnel_protocol::endpoint_ingress::Kind::Tcp
        | tunnel_protocol::endpoint_ingress::Kind::Tls
        | tunnel_protocol::endpoint_ingress::Kind::Http
        | tunnel_protocol::endpoint_ingress::Kind::Https
        | tunnel_protocol::endpoint_ingress::Kind::Ws
        | tunnel_protocol::endpoint_ingress::Kind::Wss => Kind::Tcp,
        tunnel_protocol::endpoint_ingress::Kind::Udp
        | tunnel_protocol::endpoint_ingress::Kind::TlsUdp => Kind::Udp,
        tunnel_protocol::endpoint_ingress::Kind::Http3
        | tunnel_protocol::endpoint_ingress::Kind::Quic => Kind::Tcp,
    }
}

/// 在建立工作连接期间与传输期间均遵守授权到期时间
pub(super) async fn grant_deadline(expires: Option<i64>) {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    if let Some(seconds) = expires.and_then(|value| u64::try_from(value).ok()) {
        let remaining = (UNIX_EPOCH + Duration::from_secs(seconds))
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::time::sleep(remaining).await;
    } else {
        std::future::pending::<()>().await;
    }
}
