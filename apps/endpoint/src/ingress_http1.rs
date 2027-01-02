//! 每个 HTTP 请求独立执行入口授权，协议升级仅在双向握手校验通过后生效。

use anyhow::{Context, Result};
use bytes::Bytes;
use hyper::{
    Request, Response, StatusCode, Version,
    body::Incoming,
    client::conn::http1 as client,
    header::{self, HeaderValue},
    server::conn::http1 as server,
    service::service_fn,
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{copy_bidirectional, duplex},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tunnel_protocol::endpoint_ingress::Kind;
use tunnel_transport::Io;

use super::Target;
use crate::security::{EndpointSecurity, MAX_HTTP_HEADERS};

#[path = "ingress_http1_body.rs"]
mod body;
#[path = "ingress_http1_headers.rs"]
mod headers;
pub(in crate::ingress) use body::{Check, Payload};

const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
const HTTP_CONNECTION_LIMIT: Duration = Duration::from_secs(1800);
const MAX_FIELDS: usize = 128;

pub(super) struct Service {
    pub(super) local: SocketAddr,
    pub(super) host: String,
    pub(super) prefix: String,
    pub(super) kind: Kind,
    pub(super) security: EndpointSecurity,
    pub(super) target: Arc<Target>,
}

struct Switched {
    frontend: OnUpgrade,
    backend: OnUpgrade,
    _drivers: JoinSet<()>,
}

impl Service {
    pub(super) async fn serve(self, socket: Box<dyn Io>) -> Result<()> {
        let (sender, mut switched) = mpsc::channel(1);
        let service = Arc::new(self);
        let handle = service_fn(move |request| {
            let service = service.clone();
            let sender = sender.clone();
            async move {
                let result = service
                    .exchange(request, sender)
                    .await
                    .unwrap_or_else(|status| {
                        tracing::debug!(
                            peer = %service.target.peer, local = %service.local, %status,
                            "Endpoint HTTP 请求处理失败"
                        );
                        failure(status)
                    });
                Ok::<_, Infallible>(result)
            }
        });
        let mut http = server::Builder::new();
        http.keep_alive(true)
            .max_headers(MAX_FIELDS)
            .max_buf_size(MAX_HTTP_HEADERS)
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT);
        timeout(
            HTTP_CONNECTION_LIMIT,
            http.serve_connection(TokioIo::new(socket), handle)
                .with_upgrades(),
        )
        .await
        .context("Endpoint HTTP 连接达到寿命上限")??;
        if let Ok(switched) = switched.try_recv() {
            switched.bridge().await?;
        }
        Ok(())
    }

    async fn exchange(
        &self,
        mut request: Request<Incoming>,
        switched: mpsc::Sender<Switched>,
    ) -> Result<Response<Payload>, StatusCode> {
        let peer = self.target.peer;
        let upgrade = headers::prepare(&mut request, &self.host, &self.prefix, self.kind, peer)?;
        let frontend = upgrade.as_ref().map(|_| upgrade::on(&mut request));
        let (request, check) =
            Check::request(self.security.engine(), request, peer, self.local).await?;
        let (mut reply, drivers) = open_http(self.target.clone(), request).await?;
        let bad = StatusCode::BAD_GATEWAY;
        if reply.status() == StatusCode::SWITCHING_PROTOCOLS {
            let expected = upgrade.as_ref().ok_or(bad)?;
            headers::response(reply.headers_mut(), Some(expected)).map_err(|_| bad)?;
            if let Some(check) = check {
                check.upgrade(&reply)?;
            }
            let frontend = frontend.ok_or(bad)?;
            let backend = upgrade::on(&mut reply);
            switched
                .try_send(Switched {
                    frontend,
                    backend,
                    _drivers: drivers,
                })
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            return Ok(reply.map(|_| Payload::Data(Bytes::new())));
        }
        headers::response(reply.headers_mut(), None).map_err(|_| bad)?;
        match check {
            Some(check) => check.response(reply, drivers).await,
            None => Ok(reply.map(|body| Payload::Streaming {
                body,
                _drivers: Some(drivers),
            })),
        }
    }
}

/// HTTP/3 与 HTTP/1 共用上游 HTTP/1 数据通道，HTTP/3 拒绝上游切换协议。
pub(in crate::ingress) async fn forward_http(
    target: Arc<Target>,
    request: Request<Payload>,
) -> Result<(Response<Incoming>, JoinSet<()>), StatusCode> {
    let (mut reply, drivers) = open_http(target, request).await?;
    if reply.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Err(StatusCode::BAD_GATEWAY);
    }
    headers::response(reply.headers_mut(), None).map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok((reply, drivers))
}

async fn open_http(
    target: Arc<Target>,
    mut request: Request<Payload>,
) -> Result<(Response<Incoming>, JoinSet<()>), StatusCode> {
    *request.version_mut() = Version::HTTP_11;

    // 每次请求只对应一个上游会话。请求失败、响应完成或入口撤销时一并释放两个驱动。
    let (socket, bridge) = duplex(64 * 1024);
    let peer = target.peer;
    let mut drivers = JoinSet::new();
    drivers.spawn(async move {
        if let Err(error) = target.bridge(Box::new(bridge)).await {
            tracing::debug!(%peer, %error, "Endpoint HTTP 上游连接结束");
        }
    });
    let bad = StatusCode::BAD_GATEWAY;
    let (mut sender, connection) = client::Builder::new()
        .max_headers(MAX_FIELDS)
        .max_buf_size(MAX_HTTP_HEADERS)
        .handshake(TokioIo::new(socket))
        .await
        .map_err(|_| bad)?;
    drivers.spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%peer, %error, "Endpoint HTTP 上游会话结束");
        }
    });
    let reply = timeout(RESPONSE_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| bad)?;
    Ok((reply, drivers))
}

impl Switched {
    async fn bridge(self) -> Result<()> {
        // Hyper 保存两个方向与握手同包到达的预读帧。等待 101 写出后才交给双向桥接。
        let (front, back) = timeout(HEADER_TIMEOUT, async {
            tokio::try_join!(self.frontend, self.backend)
        })
        .await
        .context("WebSocket 升级超时")??;
        let mut front = TokioIo::new(front);
        let mut back = TokioIo::new(back);
        copy_bidirectional(&mut front, &mut back).await?;
        Ok(())
    }
}

fn failure(status: StatusCode) -> Response<Payload> {
    let mut response = Response::new(Payload::Data(Bytes::new()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    if status == StatusCode::UPGRADE_REQUIRED {
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("close, upgrade"),
        );
    }
    response
}
