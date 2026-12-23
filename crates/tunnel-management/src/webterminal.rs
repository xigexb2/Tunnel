//! 浏览器终端票据接口。
//!
//! 终端票据只允许访问已授权的 TCP 映射。管理 API 在完成票据、来源和映射校验后，
//! 通过 WebSocket 桥接到原生映射端口，不启动管理进程 Shell。

use crate::{Api, ApiError, auth, failure};
use axum::{
    Extension, Json, Router,
    extract::{
        Path, Query, State as AppState, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::{delete, post},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant as TokioInstant, sleep, timeout},
};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_webterminal::{TerminalPolicy, TerminalTicket, TicketAuthority, normalize_origin};
use url::Url;
use uuid::Uuid;

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

static AUTHORITY: LazyLock<TicketAuthority> = LazyLock::new(|| {
    TicketAuthority::new(
        tunnel_pki::random_secret().into_bytes(),
        Duration::from_secs(120),
    )
    .expect("终端票据签发器配置有效")
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketInput {
    mapping: String,
    origin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionInput {
    ticket: TerminalTicket,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionQuery {
    /// URL 编码后的完整一次性票据 JSON。
    ticket: String,
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/web-terminal/tickets", post(issue))
        .route("/api/v1/web-terminal/tickets/{id}", delete(revoke))
        .route(
            "/api/v1/web-terminal/session",
            axum::routing::get(websocket).post(session),
        )
}

async fn issue(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<TicketInput>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    tunnel_protocol::validate_path(&input.mapping)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "终端映射路径无效"))?;
    let origin = normalize_origin(&input.origin).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "浏览器来源必须是有效 HTTP(S) Origin",
        )
    })?;
    let policy = TerminalPolicy::default();
    policy
        .validate()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "终端策略无效"))?;
    if !origin_allowed(&policy, &origin, &headers) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "浏览器来源未被终端策略允许",
        ));
    }
    let request_origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError(StatusCode::FORBIDDEN, "缺少浏览器来源"))?;
    if request_origin != origin {
        return Err(ApiError(StatusCode::FORBIDDEN, "浏览器来源与请求不匹配"));
    }
    let mapping = state
        .db
        .mapping(&account.username, &input.mapping)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "终端映射不存在"))?;
    if !mapping.enabled || mapping.port.is_none() || mapping.kind != "tcp" {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "终端仅支持已启用的原生 TCP 映射",
        ));
    }
    let ticket = AUTHORITY.issue_with_origin(
        &account.username,
        &input.mapping,
        &origin,
        tunnel_pki::now(),
        Instant::now(),
    );
    Ok(Json(json!({
        "ticket": ticket,
        "expires_at": ticket.expires_at,
        "frame_bytes": policy.max_frame_bytes,
        "sftp": false,
    })))
}

async fn revoke(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let revoked = AUTHORITY.revoke_for(&account.username, id);
    Ok(Json(json!({"revoked": revoked})))
}

async fn session(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<SessionInput>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let origin =
        normalize_origin(origin).map_err(|_| ApiError(StatusCode::FORBIDDEN, "浏览器来源无效"))?;
    let policy = TerminalPolicy::default();
    if !origin_allowed(&policy, &origin, &headers) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "浏览器来源未被终端策略允许",
        ));
    }
    if input.ticket.origin != origin {
        return Err(ApiError(StatusCode::FORBIDDEN, "终端来源与票据不匹配"));
    }
    if input.ticket.subject != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "终端票据归属不匹配"));
    }
    // POST 只用于兼容旧客户端的能力探测，真正的票据消费必须发生在
    // WebSocket 升级成功的 GET 路由中，避免探测请求提前烧掉一次性票据。
    let mapping = input.ticket.mapping.clone();
    let mapping_row = state
        .db
        .mapping(&account.username, &mapping)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "终端映射不存在"))?;
    if !mapping_row.enabled || mapping_row.port.is_none() || mapping_row.kind != "tcp" {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "终端仅支持已启用的原生 TCP 映射",
        ));
    }
    Err(ApiError(
        StatusCode::UPGRADE_REQUIRED,
        "浏览器会话必须使用 WebSocket GET /api/v1/web-terminal/session",
    ))
}

/// 将一次性票据绑定到原生 TCP 映射，并把浏览器二进制帧桥接到监听端口。
async fn websocket(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Query(query): Query<SessionQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let account = auth(&state, &headers, Permission::Read).await?;
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError(StatusCode::FORBIDDEN, "缺少浏览器来源"))?;
    let origin =
        normalize_origin(origin).map_err(|_| ApiError(StatusCode::FORBIDDEN, "浏览器来源无效"))?;
    let policy = TerminalPolicy::default();
    if !origin_allowed(&policy, &origin, &headers) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "浏览器来源未被终端策略允许",
        ));
    }
    let ticket: TerminalTicket = serde_json::from_str(&query.ticket)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "终端票据格式无效"))?;
    if ticket.origin != origin || ticket.subject != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "终端票据归属或来源不匹配"));
    }
    let mapping = state
        .db
        .mapping(&account.username, &ticket.mapping)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "终端映射不存在"))?;
    let port = mapping
        .port
        .filter(|_| mapping.enabled && mapping.kind == "tcp")
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "终端仅支持已启用的原生 TCP 映射",
        ))?;
    let config = native
        .config()
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "原生入口未启用"))?;
    if !config.allows_port(port) {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "原生映射端口当前不可用",
        ));
    }
    // 票据消费和原生连接放到升级回调中。只有浏览器已经完成 WebSocket
    // 协商后才会占用一次性票据，失败的 HTTP 升级不会消耗票据。
    let native_ip = config.ip;
    Ok(ws.on_upgrade(move |socket| async move {
        if AUTHORITY
            .consume(&ticket, Instant::now(), tunnel_pki::now())
            .is_err()
        {
            tracing::debug!("Web 终端票据无效或已使用");
            let mut socket = socket;
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
        match connect_native(native_ip, port).await {
            Ok(stream) => bridge(socket, stream, policy).await,
            Err(error) => {
                tracing::debug!(status = ?error.0, reason = error.1, port, "Web 终端无法连接原生映射");
                let mut socket = socket;
                let _ = socket.send(Message::Close(None)).await;
            }
        }
    }))
}

fn origin_allowed(policy: &TerminalPolicy, origin: &str, headers: &HeaderMap) -> bool {
    if !policy.allowed_origins.is_empty() {
        return policy.origin_allowed(origin);
    }
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    same_host_origin(origin, host)
}

/// 空白终端策略下只允许当前管理请求的 Host 对应来源。
///
/// Host 由管理入口或受控反向代理设置，不能信任客户端可伪造的
/// `X-Forwarded-Host` 和 `X-Forwarded-Proto`。不比较协议，兼容 TLS
/// 在反向代理终止后回源到本地 HTTP 的部署方式。
fn same_host_origin(origin: &str, host_header: &str) -> bool {
    let Ok(origin) = Url::parse(origin) else {
        return false;
    };
    if !matches!(origin.scheme(), "http" | "https") {
        return false;
    }
    let Ok(host_url) = Url::parse(&format!("http://{host_header}")) else {
        return false;
    };
    if !host_url.username().is_empty()
        || host_url.password().is_some()
        || host_url.path() != "/"
        || host_url.query().is_some()
        || host_url.fragment().is_some()
    {
        return false;
    }
    if !origin
        .host_str()
        .zip(host_url.host_str())
        .is_some_and(|(left, right)| left.eq_ignore_ascii_case(right))
    {
        return false;
    }
    match host_url.port() {
        Some(port) => origin.port_or_known_default() == Some(port),
        None => matches!(origin.port_or_known_default(), Some(80 | 443)),
    }
}

async fn connect_native(ip: IpAddr, port: u16) -> Result<TcpStream, ApiError> {
    let candidates = if ip.is_unspecified() {
        match ip {
            IpAddr::V4(_) => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            IpAddr::V6(_) => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
        }
    } else {
        vec![ip]
    };
    let mut last_error = None;
    for candidate in candidates {
        match timeout(
            WS_CONNECT_TIMEOUT,
            TcpStream::connect(SocketAddr::new(candidate, port)),
        )
        .await
        {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_error = Some(error),
            Err(error) => {
                last_error = Some(std::io::Error::new(std::io::ErrorKind::TimedOut, error))
            }
        }
    }
    tracing::debug!(?last_error, port, "Web 终端无法连接原生映射");
    Err(ApiError(StatusCode::BAD_GATEWAY, "终端映射当前不可连接"))
}

async fn bridge(mut websocket: WebSocket, stream: TcpStream, policy: TerminalPolicy) {
    let timeout_duration = Duration::from_secs(policy.idle_timeout_seconds);
    let max_frame = policy.max_frame_bytes;
    let (mut reader, mut writer) = stream.into_split();
    let mut buffer = vec![0_u8; max_frame.min(64 * 1024)];
    let idle = sleep(timeout_duration);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            biased;
            _ = &mut idle => break,
            message = websocket.recv() => {
                let Some(Ok(message)) = message else { break };
                match message {
                    Message::Binary(bytes) if bytes.len() <= max_frame => {
                        if writer.write_all(&bytes).await.is_err() { break; }
                        idle.as_mut().reset(TokioInstant::now() + timeout_duration);
                    }
                    Message::Binary(_) | Message::Text(_) => break,
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) => {}
                }
            }
            result = reader.read(&mut buffer) => {
                let Ok(size) = result else { break };
                if size == 0 { break; }
                if websocket.send(Message::binary(buffer[..size].to_vec())).await.is_err() { break; }
                idle.as_mut().reset(TokioInstant::now() + timeout_duration);
            }
        }
    }
    let _ = websocket.send(Message::Close(None)).await;
}
