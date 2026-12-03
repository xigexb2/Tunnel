//! 设备业务入口的 HTTPS 双流仅在本条双向 TLS 连接内分配和配对

use super::private_access::VisitRequest;
use super::visitors::{VisitOptions, VisitRevision, visit};
use super::{Role, ServerHooks, WebHost};
use anyhow::{Context, Result, bail, ensure};
use h2::{
    RecvStream,
    server::{Connection, SendResponse},
};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::{
    Bytes,
    http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version},
};
use tunnel_protocol::{
    OIDC_ACCESS_HEADER, PEER_GENERATION_HEADER, PEER_WINDOW_HEADER, Request as WireRequest,
    binary::envelope::Protocol, managed_visitors::Kind,
};
use tunnel_session::{DeviceUse, State};
use tunnel_storage::{self as store, Client};
use tunnel_transport::{
    self as wire, Io, Socket,
    http_stream::{
        HEADER_BYTES, HttpStream, KIND_HEADER, SEND_BYTES, SESSION_HEADER, SESSION_SUFFIX,
        STREAM_WINDOW,
    },
};
use uuid::Uuid;

const PAIR_TIMEOUT: Duration = Duration::from_secs(8);
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_millis(350);

type HttpConnection = Connection<Box<dyn Io>, Bytes>;

struct Paired {
    path: String,
    kind: Kind,
    socket: Socket,
    expires: i64,
    expected: VisitRevision,
}

pub(super) struct SessionOrigin<'a> {
    pub(super) fingerprint: String,
    pub(super) device_use: DeviceUse,
    pub(super) source: IpAddr,
    pub(super) local_port: u16,
    pub(super) server_expires: i64,
    pub(super) token: &'a wire::TransportTokenGate,
    pub(super) hooks: &'a ServerHooks,
    pub(super) web_host: Option<&'a WebHost>,
    pub(super) outer_path: Option<&'a str>,
}

pub(super) async fn serve(
    stream: Box<dyn Io>,
    state: Arc<State>,
    origin: SessionOrigin<'_>,
) -> Result<()> {
    let (device, expires) = store::authorize(&state.db, &origin.fingerprint).await?;
    let expires = expires.min(origin.server_expires);
    ensure!(expires > tunnel_pki::now(), "设备或入口证书已过期");
    tokio::select! {
        biased;
        _ = origin.device_use.cancelled() => Ok(()),
        _ = sleep(remaining(expires)) => Ok(()),
        result = serve_authorized(stream, state, &origin, device, expires) => result,
    }
}

async fn serve_authorized(
    stream: Box<dyn Io>,
    state: Arc<State>,
    origin: &SessionOrigin<'_>,
    device: Client,
    expires: i64,
) -> Result<()> {
    let mut connection = timeout(
        FRAME_TIMEOUT,
        h2::server::Builder::new()
            .max_concurrent_streams(3)
            .max_header_list_size(HEADER_BYTES)
            .max_send_buffer_size(SEND_BYTES)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(STREAM_WINDOW)
            .handshake(stream),
    )
    .await??;
    let paired = timeout(
        PAIR_TIMEOUT,
        pair(&mut connection, &state, &device, origin, expires),
    )
    .await??;
    let Some(Paired {
        path,
        kind,
        socket,
        expires,
        expected,
    }) = paired
    else {
        drain(&mut connection).await;
        return Ok(());
    };

    let active = async {
        let mut socket = socket;
        let request = match timeout(FRAME_TIMEOUT, wire::receive(&mut socket)).await?? {
            WireRequest::VisitManaged {
                kind: declared,
                grant,
            } if declared == kind => VisitRequest { kind, grant },
            WireRequest::VisitManaged { .. } => bail!("HTTP 双流业务类型与会话申请不一致"),
            _ => bail!("HTTP 双流需要服务端分配的托管租约"),
        };
        Box::pin(visit(
            state,
            socket,
            device,
            &path,
            VisitOptions {
                request,
                hooks: origin.hooks,
                expires,
                certificate: &origin.fingerprint,
                device_use: origin.device_use.clone(),
                udp_session: true,
                source: origin.source,
                local_port: origin.local_port,
                fallback: None,
                p2p_backoff: None,
                expected: Some(expected),
            },
        ))
        .await
    };
    let result = {
        let mut active = std::pin::pin!(active);
        let mut expiry = std::pin::pin!(sleep(remaining(expires)));
        tokio::select! {
            biased;
            _ = &mut expiry => Ok(()),
            result = &mut active => result,
            driver_result = reject_extra(&mut connection) => {
                // 驱动退出时，业务读取仍可收到已经缓冲的 DATA 和结束标志。
                return tokio::select! {
                    biased;
                    _ = &mut expiry => Ok(()),
                    result = timeout(DRAIN_TIMEOUT, &mut active) => result.unwrap_or(driver_result),
                };
            }
        }
    };
    drain(&mut connection).await;
    result
}

fn remaining(expires: i64) -> Duration {
    Duration::from_secs(u64::try_from(expires.saturating_sub(tunnel_pki::now())).unwrap_or(0))
}

async fn pair(
    connection: &mut HttpConnection,
    state: &State,
    device: &Client,
    origin: &SessionOrigin<'_>,
    mut expires: i64,
) -> Result<Option<Paired>> {
    let (create, mut response) = connection
        .accept()
        .await
        .transpose()?
        .context("连接未申请 HTTP 双流")?;
    if create.method() != Method::POST
        || !create.body().is_end_stream()
        || create.headers().contains_key(SESSION_HEADER)
    {
        respond(&mut response, StatusCode::BAD_REQUEST)?;
        return Ok(None);
    }
    let path = create
        .uri()
        .path()
        .strip_suffix(SESSION_SUFFIX)
        .unwrap_or_default();
    let control = control_epoch(state, device, origin).await;
    if control.is_none() {
        respond(&mut response, StatusCode::FORBIDDEN)?;
        return Ok(None);
    }
    match authorize(&create, path, device, origin) {
        Ok(expiry) => expires = expires.min(expiry),
        Err(status) => {
            respond(&mut response, status)?;
            return Ok(None);
        }
    }
    let Some((name, kind)) = one(create.headers(), KIND_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|name| Some((name, Kind::from_name(name)?)))
    else {
        respond(&mut response, StatusCode::BAD_REQUEST)?;
        return Ok(None);
    };
    let mapping_guard = state.mapping_gate.read().await;
    let Some((mapping, owner, grant_expiry)) = state
        .db
        .find_mapping(path, &device.id, name, tunnel_pki::now())
        .await?
    else {
        respond(&mut response, StatusCode::FORBIDDEN)?;
        return Ok(None);
    };
    let (route, _) = state.watch_visitor_route(&owner, path, &device.id).await;
    let expected = VisitRevision {
        mapping,
        owner,
        route,
    };
    drop(mapping_guard);
    expires = expires.min(grant_expiry.unwrap_or(i64::MAX));
    let path = path.to_owned();
    let session_path = create.uri().path().to_owned();
    let session: HeaderValue = Uuid::new_v4().to_string().parse()?;
    let mut allocated = Response::new(());
    *allocated.status_mut() = StatusCode::CREATED;
    allocated
        .headers_mut()
        .insert(SESSION_HEADER, session.clone());
    allocated
        .headers_mut()
        .insert(PEER_GENERATION_HEADER, wire::generation_header());
    response.send_response(allocated, true)?;

    let mut upload = None;
    let mut download = None;
    // 会话标识只在本 TLS 连接内有效。任一方向只允许绑定一次。
    for _ in 0..2 {
        let (request, mut response) = connection
            .accept()
            .await
            .transpose()?
            .context("HTTP 双流未完成配对")?;
        let matches = request.uri().path() == session_path
            && one(request.headers(), SESSION_HEADER) == Some(&session)
            && control_epoch(state, device, origin).await == control;
        if !matches {
            respond(&mut response, StatusCode::FORBIDDEN)?;
            return Ok(None);
        }
        match authorize(&request, &path, device, origin) {
            Ok(expiry) => expires = expires.min(expiry),
            Err(status) => {
                respond(&mut response, status)?;
                return Ok(None);
            }
        }
        match *request.method() {
            Method::PUT if upload.is_none() && !request.body().is_end_stream() => {
                respond(&mut response, StatusCode::NO_CONTENT)?;
                upload = Some(request.into_body());
            }
            Method::GET if download.is_none() && request.body().is_end_stream() => {
                download = Some(response.send_response(Response::new(()), false)?);
            }
            _ => {
                respond(&mut response, StatusCode::BAD_REQUEST)?;
                return Ok(None);
            }
        }
    }
    let (Some(upload), Some(download)) = (upload, download) else {
        bail!("HTTP 双流缺少方向")
    };
    let stream = HttpStream::new(upload, download);
    Ok(Some(Paired {
        path,
        kind,
        socket: Socket::native(Box::new(stream)).with_protocol(Protocol::Visitor),
        expires,
        expected,
    }))
}

async fn control_epoch(state: &State, device: &Client, origin: &SessionOrigin<'_>) -> Option<Uuid> {
    state
        .controls
        .lock()
        .await
        .get(&device.id)
        .filter(|control| {
            control.certificate == origin.fingerprint && !control.commands.is_closed()
        })
        .map(|control| control.generation)
}

fn authorize(
    request: &Request<RecvStream>,
    path: &str,
    device: &Client,
    origin: &SessionOrigin<'_>,
) -> Result<i64, StatusCode> {
    if request.version() != Version::HTTP_2
        || request.uri().scheme_str() != Some("https")
        || request.uri().query().is_some()
        || origin
            .web_host
            .is_some_and(|host| !host.accepts(request.uri(), request.headers()))
        || origin.outer_path.is_some_and(|outer| outer != path)
        || !Role::Visit.allows(path)
        || !origin.token.authorizes(request.headers())
        || origin.device_use.is_revoked()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    wire::peer_generation(request.headers()).map_err(|error| match error {
        wire::PeerGenerationError::Invalid => StatusCode::BAD_REQUEST,
        wire::PeerGenerationError::Unsupported(_) => StatusCode::CONFLICT,
    })?;
    let token = one(request.headers(), OIDC_ACCESS_HEADER).and_then(|header| header.to_str().ok());
    origin
        .hooks
        .oidc_expires(token, &device.id)
        .map(|expiry| expiry.unwrap_or(i64::MAX))
        .map_err(|_| StatusCode::FORBIDDEN)
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).iter();
    values.next().filter(|_| values.next().is_none())
}

fn respond(response: &mut SendResponse<Bytes>, status: StatusCode) -> Result<()> {
    let mut message = Response::new(());
    *message.status_mut() = status;
    if status == StatusCode::CONFLICT {
        message
            .headers_mut()
            .insert(PEER_WINDOW_HEADER, wire::version_window().parse()?);
    }
    response.send_response(message, true)?;
    Ok(())
}

async fn reject_extra(connection: &mut HttpConnection) -> Result<()> {
    while let Some((_, mut response)) = connection.accept().await.transpose()? {
        respond(&mut response, StatusCode::BAD_REQUEST)?;
    }
    Ok(())
}

async fn drain(connection: &mut HttpConnection) {
    connection.graceful_shutdown();
    let _ = timeout(DRAIN_TIMEOUT, reject_extra(connection)).await;
}
