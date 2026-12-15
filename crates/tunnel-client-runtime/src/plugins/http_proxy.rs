//! 允许经过认证的 HTTP 正向代理和 CONNECT 访问已登记的固定上游

mod credentials;
mod forward;
mod target;

use anyhow::{Context, Result, ensure};
use axum::body::Body;
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::Incoming,
    header::{self, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::BTreeMap, convert::Infallible, net::SocketAddr, path::Path, sync::Arc,
    sync::OnceLock, time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tunnel_transport::{accept_tcp, tune_tcp};

use super::valid_listener;

const MAX_CONNECTIONS: usize = 128;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_SESSION_TIMEOUT: Duration = Duration::from_secs(180);

/// 认证和允许的目标在启动时固定，运行时不解析 DNS
pub struct HttpProxy {
    authentication: credentials::Credentials,
    targets: target::Targets,
}

impl HttpProxy {
    pub fn prepare(
        user: &str,
        password_file: &Path,
        allowed_targets: &BTreeMap<String, SocketAddr>,
    ) -> Result<Self> {
        Ok(Self {
            authentication: credentials::Credentials::prepare(user, password_file)?,
            targets: target::Targets::prepare(allowed_targets)?,
        })
    }

    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        let local = listener.local_addr()?;
        ensure!(
            valid_listener(local),
            "HTTP 代理插件监听必须使用非零端口和本机可绑定的单播或通配地址"
        );
        ensure!(
            !self.targets.contains(local),
            "HTTP 代理插件不能把自身作为上游"
        );
        let state = Arc::new(self);
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                completed = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = completed {
                        tracing::error!(%error, "HTTP 代理会话任务异常退出");
                    }
                }
                accepted = accept_tcp(&listener), if connections.len() < MAX_CONNECTIONS => {
                    let (socket, _) = accepted?;
                    let state = state.clone();
                    connections.spawn(async move {
                        if let Err(error) = state.serve_connection(socket).await {
                            tracing::debug!(%error, "HTTP 代理会话已关闭");
                        }
                    });
                }
            }
        }
    }

    async fn serve_connection(&self, socket: TcpStream) -> Result<()> {
        tune_tcp(&socket);
        let upstream = OnceLock::new();
        let destination = &upstream;
        let service = service_fn(|request| async move {
            if request.method() != Method::CONNECT {
                return Ok::<_, Infallible>(self.forward(request).await);
            }
            let status = match self.connect(request).await {
                Ok(socket) => match destination.set(socket) {
                    Ok(()) => StatusCode::OK,
                    Err(_) => StatusCode::BAD_REQUEST,
                },
                Err(status) => status,
            };
            Ok::<_, Infallible>(response(status))
        });
        let http1::Parts { io, read_buf, .. } = timeout(
            HTTP_SESSION_TIMEOUT,
            http1::Builder::new()
                .max_headers(64)
                .max_buf_size(16 * 1024)
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(socket), service)
                .without_shutdown(),
        )
        .await
        .context("HTTP 代理会话超过时限")??;
        let Some(mut upstream) = upstream.into_inner() else {
            return Ok(());
        };
        let mut client = io.into_inner();
        // HTTP 响应已经写出。保留解析器提前读取的业务字节，并独立传播两侧 EOF。
        timeout(DIAL_TIMEOUT, upstream.write_all(&read_buf))
            .await
            .context("转发 CONNECT 预读数据超时")??;
        copy_bidirectional(&mut client, &mut upstream).await?;
        Ok(())
    }

    async fn connect(&self, request: Request<Incoming>) -> Result<TcpStream, StatusCode> {
        let authority = target::request_authority(&request).ok_or(StatusCode::BAD_REQUEST)?;
        if !self.authentication.matches(request.headers()) {
            return Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        }
        let target = self.targets.get(&authority).ok_or(StatusCode::FORBIDDEN)?;
        // 请求目标只用于索引。拨号地址始终来自操作员预先配置的白名单。
        let stream = timeout(DIAL_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        tune_tcp(&stream);
        Ok(stream)
    }

    async fn forward(&self, mut request: Request<Incoming>) -> Response<Body> {
        if !self.authentication.matches(request.headers()) {
            return response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        }
        let Some(authority) = target::prepare_forward(&mut request) else {
            return response(StatusCode::BAD_REQUEST);
        };
        let Some(destination) = self.targets.get(&authority) else {
            return response(StatusCode::FORBIDDEN);
        };
        forward::exchange(request, destination)
            .await
            .unwrap_or_else(response)
    }
}

fn response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    *response.version_mut() = Version::HTTP_11;
    if status != StatusCode::OK {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"CONNECT\", charset=\"UTF-8\""),
        );
    }
    response
}
