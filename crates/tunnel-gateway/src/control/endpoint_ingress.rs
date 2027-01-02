//! Endpoint 公网入口快照构建与控制连接派发。

use anyhow::{Context, Result, ensure};
use std::{collections::HashMap, net::SocketAddr};
use tunnel_protocol::endpoint_ingress::{Config, Kind, Route, RouteSecurity};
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
        let routes = state.db.public_routes(owner).await?;
        let (mut config, mut grants) =
            build_snapshot(state, endpoint, self.grant, routes.clone()).await?;
        // 授权编号不参与内容比较。业务路由变化时轮换 grant，使旧入口访问票据立即失效。
        let mut signature = config.clone();
        signature.grant = Uuid::nil();
        let content_digest = signature.compute_digest()?;
        let now = tunnel_pki::now();
        let changed = self.last_content_digest.as_deref() != Some(content_digest.as_str());
        let renew = now.saturating_add(10) >= self.last_expires_at;
        if !changed && !renew {
            return Ok(());
        }
        if changed && self.last_content_digest.is_some() {
            self.grant = Uuid::new_v4();
            (config, grants) = build_snapshot(state, endpoint, self.grant, routes).await?;
        }
        let sequence = self.sequence.saturating_add(1).max(1);
        config.seal(sequence, now)?;
        config.validate().context("Endpoint 入口快照校验失败")?;
        self.sequence = config.sequence;
        self.last_content_digest = Some(content_digest);
        self.last_expires_at = config.expires_at;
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
        let mapping = public_mapping(&route)?;
        let target_path = route.runtime_path();
        let base_id = Uuid::parse_str(&route.id)
            .with_context(|| format!("公网路由编号不是 UUID: {}", route.id))?;
        let kinds = endpoint_kinds(config);
        ensure!(!kinds.is_empty(), "公网路由未声明 Endpoint 入口协议");
        let mut applied_kinds = Vec::with_capacity(kinds.len());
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
                path: target_path.clone(),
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
                mapping,
                expires_at: tunnel_pki::now().saturating_add(i64::from(LEASE_SECONDS)),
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
            sequence: 0,
            issued_at: 0,
            expires_at: 0,
            digest: String::new(),
        },
        grants.into_iter().collect(),
    ))
}

fn endpoint_kinds(config: &tunnel_storage::PublicRouteConfig) -> Vec<Kind> {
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

async fn route_security(
    state: &State,
    route: &PublicRoute,
    endpoint: &str,
    kind: Kind,
) -> Result<Option<RouteSecurity>> {
    let needs_certificate = matches!(kind, Kind::Tls | Kind::Https | Kind::Wss | Kind::Http3);
    let certificate = if needs_certificate {
        let domain = state
            .db
            .public_domain(&route.config.host)
            .await?
            .with_context(|| format!("公网域名未登记: {}", route.config.host))?;
        let certificate = domain
            .certificate
            .with_context(|| format!("公网域名未配置证书: {}", route.config.host))?;
        ensure!(
            certificate.expires_at > tunnel_pki::now(),
            "公网业务证书已过期"
        );
        let material = state
            .db
            .domain_certificate_material(&domain.host, &domain.owner, &certificate.fingerprint)
            .await?
            .with_context(|| format!("公网域名证书材料不可用: {}", route.config.host))?;
        let cipher = state
            .domain_key_cipher
            .as_ref()
            .context("服务端未配置公网证书私钥解密密钥")?
            .clone();
        let owner = domain.owner;
        let host = domain.host;
        let fingerprint = certificate.fingerprint;
        let certificate_pem = material.certificate_pem.clone();
        let sealed_key = material.sealed_key;
        let key = tokio::task::spawn_blocking(move || {
            let key = cipher.open_domain_key(&owner, &host, &fingerprint, &sealed_key)?;
            String::from_utf8(key.to_vec()).context("公网证书私钥不是 UTF-8")
        })
        .await??;
        Some((certificate_pem, key))
    } else {
        None
    };
    let waf_policy = if matches!(
        kind,
        Kind::Http | Kind::Https | Kind::Http3 | Kind::Ws | Kind::Wss
    ) {
        state.waf_catalog.read().ok().and_then(|catalog| {
            catalog.route_seclang_with_endpoint(
                &route.config.provider,
                &route.runtime_path(),
                endpoint,
                route.config.waf_enabled,
            )
        })
    } else {
        None
    };
    let security_rules = state
        .db
        .endpoint_ingress_security_rules(
            &route.owner,
            &route.config.provider,
            endpoint,
            &route.runtime_path(),
        )
        .await?;
    if certificate.is_none() && waf_policy.is_none() && security_rules.is_empty() {
        return Ok(None);
    }
    Ok(Some(RouteSecurity {
        certificate_pem: certificate.as_ref().map(|(cert, _)| cert.clone()),
        private_key_pem: certificate.map(|(_, key)| key),
        waf_policy,
        security_rules,
    }))
}

fn public_mapping(route: &PublicRoute) -> Result<Mapping> {
    let target = WebOrigin::parse(&route.config.target)?.endpoint;
    let kind = route
        .config
        .targets
        .first()
        .map(|target| match target.protocol {
            tunnel_storage::PublicSocketProtocol::Tcp => "tcp",
            tunnel_storage::PublicSocketProtocol::Udp => "udp",
        })
        .unwrap_or("tcp")
        .to_owned();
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
        applied_revision: Some(route.revision),
        target,
        enabled: route.config.enabled,
    })
}
