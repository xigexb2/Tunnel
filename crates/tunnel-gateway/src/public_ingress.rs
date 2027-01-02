//! 公共域名入口以访问地址及当前路由配置授权，目标仍由提供端白名单限制

mod basic;
pub(crate) mod health;
mod http;
mod http3;
mod https;
mod listeners;
mod origin_tls;
mod socket_route;
mod tcpmux;
mod work;

use crate::{ServerHooks, TrustedProxyPeers};
use anyhow::{Result, ensure};
use std::{net::SocketAddr, ops::Deref, sync::Arc};
use tokio::sync::Semaphore;
use tunnel_session::{ActiveLinkKind, ActiveLinkMetadata, State};
use tunnel_storage::{PublicKind, PublicRoute, SecurityProtocol, normalize_public_host};

pub use health::HealthSnapshot;
pub use http::acme_http;
pub use http3::{AdminHttp3, RequestBody as Http3RequestBody};
pub use https::{
    domain_tls::validate_active_domain_certificate,
    identity::{business_key_algorithm, validate_acme_certificate, validate_uploaded_certificate},
};
pub use listeners::{PublicEndpoints, PublicListenerReservation, PublicListeners};

const MAX_WORK_STREAMS: usize = 1024;

struct PublicIngress {
    state: Arc<State>,
    hooks: ServerHooks,
    trusted_proxies: TrustedProxyPeers,
    work_slots: Arc<Semaphore>,
    endpoints: PublicEndpoints,
}

struct ResolvedRoute {
    route: PublicRoute,
    host: String,
    path: String,
    user: Option<String>,
    peer: IngressPeer,
}

#[derive(Clone, Copy)]
struct IngressPeer {
    source: SocketAddr,
    destination: SocketAddr,
    actual_local_port: u16,
    protocol: SecurityProtocol,
    web: Option<WebTransport>,
}

#[derive(Clone, Copy)]
enum WebTransport {
    Plain,
    Tls,
    Http3,
}

impl IngressPeer {
    fn matches_web_route(self, config: &tunnel_storage::PublicRouteConfig) -> bool {
        match self.web {
            None => false,
            Some(transport) => {
                config.listen_port == Some(self.actual_local_port)
                    && match transport {
                        WebTransport::Plain => !config.web_tls || config.force_https,
                        WebTransport::Tls => config.web_tls,
                        WebTransport::Http3 => config.web_http3,
                    }
            }
        }
    }
}

impl Deref for ResolvedRoute {
    type Target = PublicRoute;

    fn deref(&self) -> &PublicRoute {
        &self.route
    }
}

impl PublicIngress {
    fn new(
        state: Arc<State>,
        endpoints: PublicEndpoints,
        hooks: ServerHooks,
        trusted_proxies: TrustedProxyPeers,
    ) -> Arc<Self> {
        Arc::new(Self {
            state,
            hooks,
            trusted_proxies,
            work_slots: Arc::new(Semaphore::new(MAX_WORK_STREAMS)),
            endpoints,
        })
    }

    async fn resolve_http(
        &self,
        host: &str,
        path: &str,
        user: Option<&str>,
        peer: IngressPeer,
    ) -> Result<Option<ResolvedRoute>> {
        if peer.web.is_none() {
            return Ok(None);
        }
        self.resolve(PublicKind::Http, host, path, user, peer).await
    }

    async fn resolve_socket(
        &self,
        kind: PublicKind,
        host: &str,
        path: &str,
        user: Option<&str>,
        peer: IngressPeer,
    ) -> Result<Option<ResolvedRoute>> {
        self.resolve(kind, host, path, user, peer).await
    }

    async fn resolve_stream(
        &self,
        kind: PublicKind,
        host: &str,
        user: Option<&str>,
        peer: IngressPeer,
    ) -> Result<Option<ResolvedRoute>> {
        self.resolve(kind, host, "/", user, peer).await
    }

    async fn resolve(
        &self,
        kind: PublicKind,
        host: &str,
        path: &str,
        user: Option<&str>,
        peer: IngressPeer,
    ) -> Result<Option<ResolvedRoute>> {
        let Ok(host) = normalize_public_host(host) else {
            return Ok(None);
        };
        let _guard = self.state.mapping_gate.read().await;
        let Some(route) = self.select(kind, &host, path, user, peer).await? else {
            return Ok(None);
        };
        Ok(Some(ResolvedRoute {
            route,
            host,
            path: path.to_owned(),
            user: user.map(str::to_owned),
            peer,
        }))
    }

    /// 调用者持有映射读锁，选择与存量连接的登记可以组成同一个原子区间
    async fn select(
        &self,
        kind: PublicKind,
        host: &str,
        path: &str,
        user: Option<&str>,
        peer: IngressPeer,
    ) -> Result<Option<PublicRoute>> {
        if kind.is_socket() {
            return self.select_socket(kind, host, path, peer).await;
        }
        let candidates = tunnel_storage::public_host_candidates(host);
        let domains = self.state.db.public_domain_candidates(&candidates).await?;
        let mut owner = None;
        for host in candidates {
            let Some(domain) = domains.iter().find(|domain| domain.host == host) else {
                continue;
            };
            let tenant = owner.get_or_insert(domain.owner.as_str());
            if *tenant != domain.owner {
                // 已登记的精确名称不能降级至另一个账号的通配目标
                break;
            }
            let routes = self
                .state
                .db
                .public_routes_for_listener(&host, kind, peer.actual_local_port)
                .await?;
            let route = routes
                .into_iter()
                // 选择了 Endpoint 的公网路由只由 Endpoint 监听，Server 不应继续抢占同一端口。
                .filter(|route| route.config.ingress_endpoints.is_empty())
                .filter(|route| kind != PublicKind::Http || peer.matches_web_route(&route.config))
                .filter(|route| path.starts_with(&route.config.path))
                .filter(|route| {
                    route.config.route_user.is_none() || route.config.route_user.as_deref() == user
                })
                .max_by_key(|route| (route.config.route_user.is_some(), route.config.path.len()));
            if let Some(route) = route {
                if route.config.listen_port.is_some() {
                    ensure!(
                        self.state
                            .db
                            .public_socket_ports_permitted(&route.owner, &route.config)
                            .await?,
                        crate::server_hooks::AccessRejection::rejected()
                    );
                }
                return Ok(self.permits(&route, peer).await?.then_some(route));
            }
        }
        Ok(None)
    }

    async fn permits(&self, route: &PublicRoute, peer: IngressPeer) -> Result<bool> {
        let policy = self
            .state
            .db
            .route_access(&route.owner, &route.runtime_path())
            .await?;
        let decision = policy.as_ref().map(|access| {
            access.inspect_for(
                peer.source.ip(),
                Some(peer.protocol),
                Some(peer.actual_local_port),
            )
        });
        let (allowed, rule) = crate::private_access::security::record(
            decision.as_ref(),
            peer.source,
            peer.protocol,
            peer.actual_local_port,
            &route.config.label,
            &route.config.provider,
        );
        if !allowed {
            let kind = match route.config.kind {
                PublicKind::Http => ActiveLinkKind::PublicHttp,
                PublicKind::Https => ActiveLinkKind::PublicHttps,
                PublicKind::Tcpmux => ActiveLinkKind::TcpMux,
                PublicKind::Ws => ActiveLinkKind::PublicWs,
                PublicKind::Wss => ActiveLinkKind::PublicWss,
            };
            self.state.active_links.record_blocked(
                ActiveLinkMetadata {
                    owner: route.owner.clone(),
                    path: route.runtime_path(),
                    kind,
                    transport: None,
                    peer: Some(peer.source),
                    provider: None,
                    visitor: None,
                    target: None,
                    security_rule: None,
                    public_route: true,
                    endpoint_id: None,
                    endpoint_path: None,
                    can_limit: true,
                },
                rule.map(|index| format!("index:{index}")),
            );
        }
        Ok(allowed)
    }
}
