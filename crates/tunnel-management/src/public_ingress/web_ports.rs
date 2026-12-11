//! 管理端按账号归属、保留端口和证书资格校验 Web 监听。

use crate::{
    Api, ApiError, auth, failure,
    resources::port_probe::{PROBE_GATE, bind_available},
};
use axum::{
    Extension, Json,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
};
use serde::Serialize;
use serde_json::json;
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::{ListenerProbe, NativeIngress, PublicEndpoints};
use tunnel_protocol::Kind;
use tunnel_session::State;
use tunnel_storage::{PublicKind, PublicRouteConfig};

#[derive(Default, Serialize)]
struct AvailablePort {
    port: u16,
    http: bool,
    https: bool,
    http3: bool,
    tcpmux: bool,
}

pub(super) async fn available(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let http = state
        .db
        .available_web_ports(&account.username)
        .await
        .map_err(failure)?;
    let tcpmux = state
        .db
        .available_web_ports_for(&account.username, PublicKind::Tcpmux)
        .await
        .map_err(failure)?;
    let mut ports = BTreeMap::new();
    for (port, http3) in http {
        ports.insert(
            port,
            AvailablePort {
                port,
                http: true,
                https: true,
                http3,
                tcpmux: false,
            },
        );
    }
    for (port, _) in tcpmux {
        ports
            .entry(port)
            .or_insert_with(|| AvailablePort {
                port,
                ..Default::default()
            })
            .tcpmux = true;
    }
    let Some((ip, running)) = endpoints.web_port_snapshot().await else {
        return Ok(Json(json!([])));
    };
    let mut available = Vec::new();
    let sockets = ListenerProbe::default();
    let compat = native.compat_port_occupation();
    let _probe = PROBE_GATE.lock().await;
    for (index, mut item) in ports.into_values().enumerate() {
        if index != 0 && index % 128 == 0 {
            tokio::task::yield_now().await;
        }
        if native
            .config()
            .is_none_or(|config| !config.allows_port(item.port))
        {
            continue;
        }
        let (compat_tcp, compat_udp) = compat.get(&item.port).copied().unwrap_or_default();
        if compat_tcp {
            continue;
        }
        let address = SocketAddr::new(ip, item.port);
        let (tcp, udp) = running.get(&item.port).copied().unwrap_or_default();
        if let Some(kind) = tcp {
            item.http &= kind == PublicKind::Http;
            item.https &= kind == PublicKind::Http;
            item.tcpmux &= kind == PublicKind::Tcpmux;
        } else if !bind_available(&sockets, Kind::Tcp, address).map_err(failure)? {
            continue;
        }
        item.http3 = item.https
            && item.http3
            && !compat_udp
            && (udp || bind_available(&sockets, Kind::Udp, address).map_err(failure)?);
        if item.http || item.tcpmux {
            available.push(item);
        }
    }
    Ok(Json(json!(available)))
}

pub(super) async fn validate(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    config: &mut PublicRouteConfig,
    creating: bool,
) -> Result<(), ApiError> {
    config.normalize().map_err(failure)?;
    let Some(port) = config.listen_port else {
        return Ok(());
    };
    if native
        .config()
        .is_none_or(|config| !config.allows_port(port))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择非服务端专用端口"));
    }
    if !config.enabled && !creating {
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
            "该端口未向路由的所有目标客户端开放",
        ));
    }
    if native.compat_port_occupied(port, Kind::Tcp)
        || (config.web_http3 && native.compat_port_occupied(port, Kind::Udp))
    {
        return Err(ApiError(StatusCode::CONFLICT, "业务端口已分配"));
    }
    if config.enabled
        && config.web_tls
        && !has_active_certificate(state, owner, &config.host).await?
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请先为该域名配置有效的业务证书",
        ));
    }
    Ok(())
}

async fn has_active_certificate(state: &State, owner: &str, host: &str) -> Result<bool, ApiError> {
    let Some(domain) = state.db.public_domain(host).await.map_err(failure)? else {
        return Ok(false);
    };
    if domain.owner != owner {
        return Ok(false);
    }
    if let Some(certificate) = domain.certificate {
        return Ok(certificate.expires_at > tunnel_pki::now());
    }
    if host.starts_with("*.") || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(false);
    }
    let Some((_, suffix)) = host
        .split_once('.')
        .filter(|(_, suffix)| suffix.contains('.'))
    else {
        return Ok(false);
    };
    Ok(state
        .db
        .public_domain(&format!("*.{suffix}"))
        .await
        .map_err(failure)?
        .filter(|domain| domain.owner == owner)
        .and_then(|domain| domain.certificate)
        .is_some_and(|certificate| certificate.expires_at > tunnel_pki::now()))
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
                    .listen_port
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
