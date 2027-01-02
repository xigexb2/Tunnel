//! 管理端按账号归属、保留端口和证书资格校验 Web 监听。

use crate::{
    Api, ApiError, auth, failure,
    resources::port_probe::{PROBE_GATE, bind_available},
};
use axum::{
    Extension, Json,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{net::SocketAddr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::{ListenerProbe, NativeIngress, PublicEndpoints};
use tunnel_protocol::Kind;
use tunnel_session::State;
use tunnel_storage::PublicRouteConfig;

#[derive(Serialize)]
pub(super) struct AvailablePort {
    pub(super) port: u16,
    http: bool,
    https: bool,
    http3: bool,
    tcpmux: bool,
    udp: bool,
}

#[derive(Deserialize)]
pub(super) struct AvailableQuery {
    endpoint_ids: Option<String>,
    route_id: Option<uuid::Uuid>,
}

pub(super) async fn available(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
    Query(query): Query<AvailableQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let endpoint_ids = query
        .endpoint_ids
        .as_deref()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if endpoint_ids.len() > 64
        || !state
            .db
            .endpoint_nodes_enabled_for_owner(&account.username, &endpoint_ids)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择已启用的端点"));
    }
    let except = query.route_id.map(|id| id.to_string());
    let ports = candidates(
        &state,
        &native,
        &endpoints,
        &account.username,
        &endpoint_ids,
        except.as_deref(),
        true,
    )
    .await?;
    Ok(Json(json!(ports)))
}

/// 共享端口复用已有 TCP 监听。只有 Web 请求需要额外判断同号 UDP 的 HTTP/3 资格。
pub(super) async fn candidates(
    state: &State,
    native: &NativeIngress,
    endpoints: &PublicEndpoints,
    owner: &str,
    ingress_endpoints: &[String],
    except_id: Option<&str>,
    check_http3: bool,
) -> Result<Vec<AvailablePort>, ApiError> {
    let _guard = state.mapping_gate.read().await;
    let ports = state
        .db
        .available_web_ports(owner, ingress_endpoints, except_id)
        .await
        .map_err(failure)?;
    // 端点由远程节点独占监听，不查询或探测服务器的同号端口。
    if !ingress_endpoints.is_empty() {
        return Ok(ports
            .into_iter()
            .map(|(port, tcp, udp)| AvailablePort {
                port,
                http: tcp,
                https: tcp,
                http3: tcp && udp,
                tcpmux: tcp,
                udp,
            })
            .collect());
    }
    let (ip, running) = endpoints.web_port_snapshot().map_or(
        (std::net::IpAddr::from([0, 0, 0, 0]), Default::default()),
        |value| value,
    );
    let mut available = Vec::with_capacity(ports.len());
    let sockets = ListenerProbe::default();
    let compat = native.compat_port_occupation();
    let _probe = PROBE_GATE.lock().await;
    for (index, (port, _, http3)) in ports.into_iter().enumerate() {
        if index != 0 && index % 128 == 0 {
            tokio::task::yield_now().await;
        }
        let (compat_tcp, compat_udp) = compat.get(&port).copied().unwrap_or_default();
        if !native.allows_port(port) || compat_tcp {
            continue;
        }
        let address = SocketAddr::new(ip, port);
        let (tcp, udp) = running
            .get(&port)
            .map(|(kinds, udp)| (!kinds.is_empty(), *udp))
            .unwrap_or_default();
        if !tcp
            && !tunnel_gateway::acme_http::can_share_web(address)
            && !bind_available(&sockets, Kind::Tcp, address).map_err(failure)?
        {
            continue;
        }
        let http3 = check_http3
            && http3
            && !compat_udp
            && (udp || bind_available(&sockets, Kind::Udp, address).map_err(failure)?);
        available.push(AvailablePort {
            port,
            http: true,
            https: true,
            http3,
            tcpmux: true,
            udp: false,
        });
    }
    Ok(available)
}

pub(super) async fn validate(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    config: &mut PublicRouteConfig,
    previous: Option<&PublicRouteConfig>,
) -> Result<(), ApiError> {
    config
        .normalize()
        .map_err(super::configuration::write_error)?;
    let disable_only = previous.is_some_and(|before| config.is_disable_only(before));
    if !state
        .db
        .endpoint_nodes_enabled_for_owner(owner, &config.ingress_endpoints)
        .await
        .map_err(failure)?
    {
        // 仅停用已有路由时保留原入口引用，便于管理员在节点离线或停用后完成收敛。
        if !disable_only {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "所选 Endpoint 节点不存在或已停用",
            ));
        }
    }
    let port = config.listener_port().ok_or(ApiError(
        StatusCode::BAD_REQUEST,
        "请从端口池选择业务监听端口",
    ))?;
    if config.ingress_endpoint.is_none() && !native.allows_port(port) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择非服务端专用端口"));
    }
    // 即使证书失效，仍允许停用原有路由。新建的停用路由和编辑操作必须完整校验。
    if disable_only {
        return Ok(());
    }
    if config.requires_certificate() || config.kind.is_socket() {
        validate_domain(state, owner, &config.host, config.requires_certificate()).await?;
    }
    if !config.enabled && previous.is_some() {
        return Ok(());
    }
    if !state
        .db
        .public_socket_ports_permitted(owner, config)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "该端口未向路由的所有目标开放",
        ));
    }
    if config.ingress_endpoints.is_empty()
        && (native.compat_port_occupied(port, Kind::Tcp)
            || (config.web_http3 && native.compat_port_occupied(port, Kind::Udp)))
    {
        return Err(ApiError(StatusCode::CONFLICT, "业务端口已分配"));
    }
    Ok(())
}

/// 只使用当前账号的在线证书。仅在精确域名未配置证书时，才选取同账号的一级通配证书。
pub(super) async fn validate_domain(
    state: &State,
    owner: &str,
    host: &str,
    tls: bool,
) -> Result<(), ApiError> {
    let mut names = vec![host.to_owned()];
    if tls
        && !host.starts_with("*.")
        && host.parse::<std::net::Ipv4Addr>().is_err()
        && let Some((_, suffix)) = host.split_once('.')
        && suffix.contains('.')
    {
        names.push(format!("*.{suffix}"));
    }
    let domains = state
        .db
        .public_domain_candidates(&names)
        .await
        .map_err(failure)?;
    let exact = domains
        .iter()
        .find(|domain| domain.host == host && domain.owner == owner)
        .ok_or(ApiError(
            StatusCode::FORBIDDEN,
            "请选择当前账号下已登记的域名",
        ))?;
    if !tls {
        return Ok(());
    }
    let domain = if exact.certificate.is_some() {
        Some(exact)
    } else {
        domains
            .iter()
            .find(|domain| domain.owner == owner && domain.certificate.is_some())
    }
    .ok_or(ApiError(
        StatusCode::BAD_REQUEST,
        "请先为该域名配置有效的业务证书",
    ))?;
    tunnel_gateway::validate_active_domain_certificate(state, domain)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "该域名的当前证书不可用，请先更新有效证书",
            )
        })
}

pub(crate) async fn revoke_unpermitted(
    state: &State,
    endpoints: &PublicEndpoints,
    group: Option<&str>,
    ports: &[u16],
) -> anyhow::Result<()> {
    state.domain_certificates_changed.send_replace(());
    let mut after = String::new();
    loop {
        let routes = state.db.active_web_port_routes(&after, group).await?;
        let Some(last) = routes.last() else { break };
        after.clone_from(&last.id);
        for route in routes {
            if (ports.is_empty()
                || route
                    .config
                    .listener_port()
                    .is_some_and(|port| ports.contains(&port)))
                && !state
                    .db
                    .public_socket_ports_permitted(&route.owner, &route.config)
                    .await?
            {
                state.stop_route(&route.owner, &route.runtime_path()).await;
            }
        }
    }
    endpoints.close_unused(&state.db).await
}
