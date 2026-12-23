//! 在设备密钥授权边界内交付原生、FRP 和中微子客户端的配置和证书。
//! author: xigexb
//! data: 2026-12-12T13:43:15+08:00
//! since: 0.0.2

mod files;
mod frp;
mod input;
mod neutrino;

use super::{
    Api, ApiError, ClientPublicEndpoints, GatewayRotation,
    accounts::{auth, session_account},
    compat_clients::{CompatClients, FrpSettings, NeutrinoSettings},
    failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    response::Response,
    routing::{get, post},
};
use files::Files;
use input::{Artifact, Draft, Proxy, Transport};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_protocol::{DEFAULT_CONTROL_PORT, DEFAULT_WEB_PORT};
use tunnel_session::State;
use tunnel_storage::{ClientType, DeviceKeyCipher};
use uuid::Uuid;
use zeroize::Zeroizing;

const CLEAR_LIMIT: usize = 64 * 1024;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/clients/{id}/deployment",
            post(export).layer(DefaultBodyLimit::max(CLEAR_LIMIT * 4 / 3 + 1024)),
        )
        .route("/api/v1/clients/{id}/deployment/options", get(options))
}

fn invalid(message: &'static str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, message)
}
fn unavailable(message: &'static str) -> ApiError {
    ApiError(StatusCode::CONFLICT, message)
}
fn missing() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "客户端不存在")
}

/// 校验当前账号拥有指定客户端，管理路由中间件另外检查 clients.key 授权。
async fn owned(
    state: &State,
    headers: &HeaderMap,
    id: &str,
) -> Result<(String, ClientType), ApiError> {
    let owner = auth(state, headers, Permission::Configure).await?.username;
    if !state.db.owns_client(&owner, id).await.map_err(failure)? {
        return Err(missing());
    }
    let kind = state
        .db
        .client_type(id)
        .await
        .map_err(failure)?
        .ok_or_else(missing)?;
    Ok((owner, kind))
}

/// WSS 没有可供共享监听器区分的专用前导标记，使用显式启用的独立入口。
fn frp_port(
    transport: Transport,
    settings: &FrpSettings,
    endpoints: &ClientPublicEndpoints,
) -> Option<u16> {
    match transport {
        Transport::Tcp | Transport::Websocket => Some(endpoints.control),
        Transport::Kcp => Some(endpoints.kcp),
        Transport::Quic => settings
            .quic
            .map(|addr| endpoints.quic.unwrap_or(addr.port())),
        Transport::Wss => (settings.legacy_tcp_listener
            && settings.https != Some(settings.control))
        .then_some(settings.control.port()),
    }
}

fn neutrino_port(
    tls: bool,
    settings: &NeutrinoSettings,
    endpoints: &ClientPublicEndpoints,
) -> Option<u16> {
    if tls {
        return settings.tls_cert_pem.is_some().then_some(endpoints.control);
    }
    if settings.shared_plain {
        return Some(endpoints.control);
    }
    settings
        .legacy_tcp_listener
        .then_some(settings.plain_listen.port())
}

async fn options(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    Extension(endpoints): Extension<ClientPublicEndpoints>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Api {
    let device = id.to_string();
    let _guard = state.mapping_gate.read().await;
    owned(&state, &headers, &device).await?;
    let (frp, neutrino) = store.load().await.map_err(failure)?;
    let transports = [
        Transport::Tcp,
        Transport::Websocket,
        Transport::Wss,
        Transport::Kcp,
        Transport::Quic,
    ]
    .into_iter()
    .filter(|t| frp_port(*t, &frp, &endpoints).is_some())
    .map(Transport::as_str)
    .collect::<Vec<_>>();
    let legacy = neutrino::bindings(&neutrino, &device)
        .enumerate()
        .map(|(index, entry)| json!({"index":index,"client_id":entry.client_id}))
        .collect::<Vec<_>>();
    Ok(Json(
        json!({"host":endpoints.host,"port":endpoints.control,"web_port":endpoints.web,
        "legacy_neutrino":legacy,"frp_transports":transports,
        "neutrino_tls":neutrino.tls_cert_pem.is_some(),"neutrino_plain":neutrino_port(false,&neutrino,&endpoints).is_some(),
        "neutrino_revision":neutrino.revision}),
    ))
}

async fn export(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    Extension(endpoints): Extension<ClientPublicEndpoints>,
    Extension(gateway): Extension<Arc<GatewayRotation>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    Path(id): Path<Uuid>,
    request: Request,
) -> Result<Response, ApiError> {
    let headers = request.headers().clone();
    write_guard(&headers)?;
    let input: Draft = crate::compat_clients::routes::envelope(request, CLEAR_LIMIT).await?;
    input.validate()?;
    let _guard = state.mapping_gate.read().await;
    // 一次性信封解密可能晚于首次路由鉴权，在读取密钥前重新确认会话授权。
    role_permissions::authorize(
        &permissions,
        &state,
        &headers,
        "/api/v1/clients/{id}/deployment",
        &Method::POST,
    )
    .await?;
    let device = id.to_string();
    let (owner, kind) = owned(&state, &headers, &device).await?;
    let actor = session_account(&state, &headers).await?;
    let host = input.host.as_deref().unwrap_or(&endpoints.host);
    let (frp, neutrino) = store.load().await.map_err(failure)?;
    let kind = if input.legacy_index.is_some() {
        ClientType::Neutrino
    } else {
        kind
    };
    let (key, wire_id) = if let Some(index) = input.legacy_index {
        let record = neutrino::bindings(&neutrino, &device)
            .nth(index)
            .ok_or_else(|| unavailable("该中微子凭据已更新，请刷新"))?;
        (record.license_key.clone(), record.client_id.clone())
    } else {
        let key = state
            .db
            .reveal_client_key(&cipher, &owner, &actor.username, id)
            .await
            .map_err(failure)?
            .ok_or_else(missing)?;
        (Zeroizing::new(key), device.clone())
    };
    let default_port = match kind {
        ClientType::Native => Some(endpoints.control),
        ClientType::Frp => frp_port(input.transport, &frp, &endpoints),
        ClientType::Neutrino => neutrino_port(
            input.tls.unwrap_or(neutrino.tls_cert_pem.is_some()),
            &neutrino,
            &endpoints,
        ),
    }
    .ok_or_else(|| unavailable("所选传输入口尚未配置"))?;
    let port = input.port.unwrap_or(default_port);
    let files = match kind {
        ClientType::Native => {
            if state
                .db
                .client_mqtt_access(&device)
                .await
                .map_err(failure)?
                .is_some()
            {
                return Err(unavailable(
                    "MQTT 接入请在本客户端的证书页下载含 Broker 配置的专用证书部署包",
                ));
            }
            let authority = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_string()
            };
            let web_port = input.web_port.unwrap_or(endpoints.web);
            // 按最终对外端口判断，保留端口映射和用户填写的自定义端口。
            let endpoint = |scheme: &str, port: u16, default: u16| {
                let value = if port == default {
                    format!("{scheme}://{authority}")
                } else {
                    format!("{scheme}://{authority}:{port}")
                };
                serde_json::to_string(&value).map_err(failure)
            };
            let control = endpoint("tls", port, DEFAULT_CONTROL_PORT)?;
            let web = endpoint("https", web_port, DEFAULT_WEB_PORT)?;
            let relay = endpoint("tls", endpoints.relay, tunnel_protocol::DEFAULT_RELAY_PORT)?;
            let quic_port = endpoints.quic.unwrap_or(endpoints.relay);
            let quic = endpoint("quic", quic_port, tunnel_protocol::DEFAULT_RELAY_PORT)?;
            let kcp = endpoint(
                "kcp",
                endpoints.kcp,
                tunnel_protocol::relay_protocol::DEFAULT_KCP_RELAY_PORT,
            )?;
            let encoded_key = serde_json::to_string(key.as_str()).map_err(failure)?;
            let mut files = Files::new(
                "client.yml",
                format!(
                    "tunnel_server_endpoint: {control}\ntunnel_server_web_endpoint: {web}\ntunnel_server_relay_endpoint: {relay}\ntunnel_server_relay_endpoints: [{quic}, {kcp}]\nroot: \"cert/root.pem\"\nclient_key: {encoded_key}\n"
                ),
            );
            files.register(
                "cert/root.pem",
                input
                    .needs("cert/root.pem")
                    .then(|| gateway.deployment_root().as_bytes().to_vec()),
            );
            files
        }
        ClientType::Frp => {
            if input.tls == Some(false) {
                return Err(invalid("FRP 实例证书需要 TLS"));
            }
            let config = frp::render(&frp, host, port, id, &key, input.transport, &input.proxies)?;
            let mut files = Files::new("frpc.toml", config);
            let root = if input.needs("frp-ca.pem") {
                let chain = frp
                    .tls_cert_pem
                    .as_deref()
                    .ok_or_else(|| unavailable("尚未保存 FRP 网关证书"))?;
                Some(frp::gateway_trust(chain)?.into_bytes())
            } else {
                None
            };
            files.register("frp-ca.pem", root);
            let (mut cert, mut private_key) = (None, None);
            if input.needs("frpc-cert.pem") || input.needs("frpc-key.pem") {
                if role_permissions::effective(&permissions, &actor)
                    .await
                    .contains("clients.configure")
                    && !store
                        .ensure_frp_client_certificate(id)
                        .await
                        .map_err(failure)?
                {
                    return Err(unavailable("FRP 实例证书已吊销，请先重新签发"));
                }
                let (chain, mut pem) = store
                    .frp_client_material(id)
                    .await
                    .map_err(failure)?
                    .ok_or_else(|| {
                        unavailable("请先由具有客户端配置权限的账号签发 FRP 实例证书")
                    })?;
                cert = Some(chain.into_bytes());
                if input.needs("frpc-key.pem") {
                    private_key = Some(std::mem::take(&mut *pem).into_bytes())
                }
            }
            files.register("frpc-cert.pem", cert);
            files.register("frpc-key.pem", private_key);
            files
        }
        ClientType::Neutrino => neutrino::build(&input, &neutrino, host, port, &key, &wire_id)?,
    };
    role_permissions::authorize(
        &permissions,
        &state,
        &headers,
        "/api/v1/clients/{id}/deployment",
        &Method::POST,
    )
    .await?;
    let response = files.respond(&input, id, host, port)?;
    state.history.operation(
        &actor.username,
        &device,
        "export_client_deployment",
        "success",
    );
    Ok(response)
}
