//! Endpoint 公网入口快照构建与控制连接派发。

use super::endpoint_security::route_security;
use anyhow::{Context, Result, ensure};
use std::{collections::HashMap, net::SocketAddr};
use tunnel_protocol::endpoint_ingress::{Config, Kind, Route};
use tunnel_session::{EndpointIngressRoute, State};
use tunnel_storage::{Mapping, PublicKind, PublicRoute, SERVER_PROVIDER, WebOrigin};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

const LEASE_SECONDS: u8 = 30;

pub(super) struct Dispatcher {
    grant: Uuid,
    sequence: u64,
    last_content_digest: Option<String>,
    last_expires_at: i64,
}

impl Dispatcher {
    pub(super) fn new() -> Self {
        Self {
            grant: Uuid::new_v4(),
            sequence: 0,
            last_content_digest: None,
            last_expires_at: 0,
        }
    }

    /// 读取当前账号路由，变更时登记 grant 并下发一次新快照。
    pub(super) async fn dispatch(
        &mut self,
        state: &State,
        socket: &mut Socket,
        owner: &str,
        endpoint: &str,
        generation: Uuid,
    ) -> Result<()> {
        let mut routes = state.db.public_routes(owner).await?;
        let permitted = state.db.permitted_public_route_ids(owner).await?;
        routes.retain(|route| permitted.contains(&route.id));
        routes.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        let (mut config, grants) = build_snapshot(state, endpoint, self.grant, routes).await?;
        // 授权编号不参与内容比较。业务路由变化时轮换 grant，使旧入口访问票据立即失效。
        let content_digest = config.revision.clone();
        let now = tunnel_pki::now();
        let changed = self.last_content_digest.as_deref() != Some(content_digest.as_str());
        // 短租约在三分之一处续租，为网络延迟与设备时钟偏差保留余量。
        let renew = now.saturating_add(21) >= self.last_expires_at;
        if !changed && !renew {
            return Ok(());
        }
        if changed && self.last_content_digest.is_some() {
            self.grant = Uuid::new_v4();
            config.grant = self.grant;
        }
        let sequence = self.sequence.saturating_add(1).max(1);
        config.seal(sequence, now)?;
        config.validate().context("Endpoint 入口快照校验失败")?;
        let transfer = config.transfer()?;
        if changed {
            state
                .endpoint_port_status
                .invalidate(endpoint, generation)
                .await;
        }
        self.sequence = config.sequence;
        self.last_content_digest = Some(content_digest);
        self.last_expires_at = config.expires_at;
        let controls = state.controls.lock().await;
        ensure!(
            controls
                .get(endpoint)
                .is_some_and(|c| c.generation == generation),
            "端点控制连接已更换"
        );
        state
            .endpoint_ingress
            .replace(
                endpoint,
                generation,
                config.grant,
                config.revision.clone(),
                config.sequence,
                config.digest.clone(),
                config.expires_at,
                grants,
            )
            .await;
        drop(controls);
        if let Some(data) = transfer {
            use tunnel_protocol::endpoint_ingress::transfer::{PART_BYTES, Part};
            for (index, chunk) in data.chunks(PART_BYTES).enumerate() {
                let part = Part {
                    sequence,
                    total: data.len(),
                    offset: index * PART_BYTES,
                    data: chunk.to_vec(),
                };
                wire::send(
                    socket,
                    &tunnel_protocol::Response::EndpointIngressPart { part },
                )
                .await?;
            }
            return Ok(());
        }
        wire::send(
            socket,
            &tunnel_protocol::Response::EndpointIngressConfig { config },
        )
        .await
    }
}

async fn build_snapshot(
    state: &State,
    endpoint: &str,
    grant: Uuid,
    routes: Vec<PublicRoute>,
) -> Result<(Config, Vec<(String, EndpointIngressRoute)>)> {
    let mut output = Vec::new();
    let mut grants = HashMap::new();
    for route in routes {
        let config = &route.config;
        if !config.enabled
            || !config.ingress_endpoints.iter().any(|id| id == endpoint)
            || config.provider == SERVER_PROVIDER
        {
            continue;
        }
        let Some(port) = config.listener_port() else {
            continue;
        };
        if let Err(error) = config.validate_endpoint() {
            tracing::warn!(endpoint, route = %route.id, %error, "入口配置无法安全执行，已撤销该业务");
            continue;
        }
        let mapping = public_mapping(&route)?;
        let target_path = format!("/endpoint/{}", route.id);
        let base_id = Uuid::parse_str(&route.id)
            .with_context(|| format!("公网路由编号不是 UUID: {}", route.id))?;
        let kinds = endpoint_kinds(config);
        ensure!(!kinds.is_empty(), "公网路由未声明 Endpoint 入口协议");
        let mut applied_kinds = Vec::with_capacity(kinds.len());
        let first_listener = output.len();
        for (offset, kind) in kinds.iter().copied().enumerate() {
            let security = match route_security(state, &route, endpoint, kind).await {
                Ok(security) => security,
                Err(error) => {
                    tracing::warn!(
                        route = %route.id,
                        kind = ?kind,
                        %error,
                        "Endpoint 入口缺少可下发的安全材料，已跳过该协议"
                    );
                    continue;
                }
            };
            let id = if offset == 0 {
                base_id
            } else {
                // 现有路由编号来自 UUID，子协议沿用同一授权路径但使用稳定派生编号。
                let mut bytes = *base_id.as_bytes();
                bytes[15] = bytes[15].wrapping_add(offset as u8);
                Uuid::from_bytes(bytes)
            };
            output.push(Route {
                id,
                path: config.path.clone(),
                listen: SocketAddr::from(([0, 0, 0, 0], port)),
                host: config.host.clone(),
                kind,
                target_client: config.provider.clone(),
                target_path: target_path.clone(),
                route_revision: route.revision.to_string(),
                security,
            });
            applied_kinds.push(kind);
        }
        if applied_kinds.is_empty() {
            continue;
        }
        grants.insert(
            target_path.clone(),
            EndpointIngressRoute {
                owner: route.owner.clone(),
                port,
                mapping,
                // 同一业务可能同时包含 HTTPS 和 HTTP/3，任一监听的策略变化都撤销旧会话。
                ingress_digest: snapshot_revision(endpoint, &output[first_listener..])?,
                kinds: applied_kinds,
                target_client: config.provider.clone(),
                route_revision: route.revision,
            },
        );
    }
    Ok((
        Config {
            grant,
            revision: snapshot_revision(endpoint, &output)?,
            lease_seconds: LEASE_SECONDS,
            routes: output,
            gateway_port: state.visitor_gateway_port,
            sequence: 0,
            issued_at: 0,
            expires_at: 0,
            digest: String::new(),
        },
        grants.into_iter().collect(),
    ))
}

fn endpoint_kinds(config: &tunnel_storage::PublicRouteConfig) -> Vec<Kind> {
    if let Some(kind) = config.endpoint_protocol {
        return vec![kind];
    }
    match config.kind {
        PublicKind::Http if config.web_tls && config.web_http3 => vec![Kind::Https, Kind::Http3],
        PublicKind::Http if config.web_tls => vec![Kind::Https],
        PublicKind::Http => vec![Kind::Http],
        // HTTPS 入口必须保留 HTTP 语义，让 Endpoint 执行 Host、WAF 和
        // Web 入口校验。使用 Kind::Tls 会把 HTTPS 错当作透明 TLS 透传。
        PublicKind::Https => vec![Kind::Https],
        PublicKind::Tcpmux => vec![Kind::Tcp],
        PublicKind::Ws => vec![Kind::Ws],
        PublicKind::Wss => vec![Kind::Wss],
    }
}

fn snapshot_revision(endpoint: &str, routes: &[Route]) -> Result<String> {
    let bytes = serde_json::to_vec(&(endpoint, routes))?;
    Ok(tunnel_pki::fingerprint(&bytes))
}

fn public_mapping(route: &PublicRoute) -> Result<Mapping> {
    let target = if route.config.kind == PublicKind::Http {
        WebOrigin::parse(&route.config.target)?.endpoint
    } else {
        route.config.target.clone()
    };
    let kind = if route.config.endpoint_protocol == Some(Kind::Udp) {
        "udp".to_owned()
    } else {
        route
            .config
            .targets
            .first()
            .map(|target| match target.protocol {
                tunnel_storage::PublicSocketProtocol::Tcp => "tcp",
                tunnel_storage::PublicSocketProtocol::Udp => "udp",
            })
            .unwrap_or("tcp")
            .to_owned()
    };
    Ok(Mapping {
        path: route.runtime_path(),
        label: route.config.label.clone(),
        note: "Endpoint 公网入口目标".into(),
        apply_global_security_group: true,
        apply_client_security_group: true,
        kind,
        provider: route.config.provider.clone(),
        port: None,
        business_protocols: Vec::new(),
        first_data_timeout_secs: 10,
        server_speaks_first: false,
        udp_policy: None,
        target_protocol: None,
        target_idle_ms: None,
        target_adapter: None,
        proxy_protocol: route.config.proxy_protocol,
        relay_protocol: route.config.relay_protocol,
        relay_compression: route.config.relay_compression,
        applied_revision: None,
        target,
        enabled: route.config.enabled,
    })
}
