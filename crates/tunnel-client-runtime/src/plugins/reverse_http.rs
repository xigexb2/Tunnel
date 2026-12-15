//! 本地 HTTP 反向代理只连接配置中指定的上游地址

use super::listener_tls;
use anyhow::{Context, Result, ensure};
use axum::body::Body;
use hyper::{
    Request, Response, StatusCode, Version,
    body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint},
    client::conn::http1 as client,
    header::{CONNECTION, HeaderMap, HeaderValue},
    server::conn::http1 as server,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tunnel_transport::{self as wire, Io};

use super::valid_listener;

pub(super) mod headers;
mod tls;

const MAX_CONNECTIONS: usize = 64;
const MAX_HEADERS: usize = 64;
const MAX_HEAD_BYTES: usize = 32 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(180);

/// HTTPS 上游的独立信任根和证书名称
pub struct ReverseHttpTls<'a> {
    pub server_name: &'a str,
    pub ca_file: &'a Path,
}

/// 本地主机 HTTPS 入口使用的 PEM 证书链与独立私钥
pub struct ReverseListenerTls<'a> {
    pub certificate_file: &'a Path,
    pub key_file: &'a Path,
}

/// 启动前校验上游、信任材料和头字段改写
pub struct ReverseHttp {
    upstream: SocketAddr,
    tls: Option<tls::UpstreamTls>,
    listener_tls: Option<listener_tls::ListenerTls>,
    rewrite_host: Option<HeaderValue>,
    request_headers: HeaderMap,
}

impl ReverseHttp {
    pub fn prepare(
        upstream: SocketAddr,
        tls: Option<ReverseHttpTls<'_>>,
        rewrite_host: Option<&str>,
        request_headers: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let upstream = match upstream {
            SocketAddr::V6(address) => {
                ensure!(address.scope_id() == 0, "上游 IPv6 地址不能包含区域编号");
                SocketAddr::new(IpAddr::V6(*address.ip()).to_canonical(), address.port())
            }
            address => address,
        };
        let internal = match upstream.ip() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
        };
        ensure!(
            internal && upstream.port() != 0,
            "上游必须为指定非零端口的私网或回环 IP 地址"
        );
        Ok(Self {
            upstream,
            tls: tls.map(tls::UpstreamTls::prepare).transpose()?,
            listener_tls: None,
            rewrite_host: rewrite_host.map(headers::host_value).transpose()?,
            request_headers: headers::overrides(request_headers)?,
        })
    }

    pub fn with_listener_tls(mut self, identity: ReverseListenerTls<'_>) -> Result<Self> {
        self.listener_tls = Some(listener_tls::prepare(
            identity.certificate_file,
            identity.key_file,
            &[b"http/1.1"],
        )?);
        Ok(self)
    }

    pub async fn serve(mut self, listener: TcpListener) -> Result<()> {
        let local = listener.local_addr()?;
        ensure!(
            valid_listener(local),
            "HTTP 插件监听必须使用非零端口和本机可绑定的单播或通配地址"
        );
        ensure!(local != self.upstream, "HTTP 插件不能把自身作为上游");
        let tls = self
            .listener_tls
            .take()
            .map(listener_tls::ListenerTls::start);
        let state = Arc::new(self);
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = connections.join_next(), if !connections.is_empty() => {}
                accepted = wire::accept_tcp(&listener), if connections.len() < MAX_CONNECTIONS => {
                    let (socket, _) = accepted?;
                    let state = state.clone();
                    let acceptor = match &tls {
                        Some(tls) => {
                            let Some(acceptor) = tls.acceptor() else { continue };
                            Some(acceptor)
                        }
                        None => None,
                    };
                    connections.spawn(state.serve_connection(socket, acceptor));
                }
            }
        }
    }

    async fn serve_connection(self: Arc<Self>, socket: TcpStream, tls: Option<TlsAcceptor>) {
        let socket: Box<dyn Io> = match tls {
            Some(tls) => match timeout(DIAL_TIMEOUT, tls.accept(socket)).await {
                Ok(Ok(socket)) => Box::new(socket),
                _ => return,
            },
            None => Box::new(socket),
        };
        let service = service_fn(move |request| {
            let state = self.clone();
            async move { Ok::<_, Infallible>(state.forward(request).await) }
        });
        let mut http = server::Builder::new();
        http.keep_alive(false)
            .max_headers(MAX_HEADERS)
            .max_buf_size(MAX_HEAD_BYTES)
            .timer(TokioTimer::new())
            .header_read_timeout(DIAL_TIMEOUT);
        let _ = timeout(
            CONNECTION_TIMEOUT,
            http.serve_connection(TokioIo::new(socket), service),
        )
        .await;
    }

    async fn forward(&self, mut request: Request<Incoming>) -> Response<Body> {
        if let Err(status) = headers::prepare_request(
            &mut request,
            self.rewrite_host.as_ref(),
            &self.request_headers,
        ) {
            return empty(status);
        }
        let (mut sender, driver) = match timeout(DIAL_TIMEOUT, self.dial()).await {
            Ok(Ok(ready)) => ready,
            Ok(Err(error)) => {
                tracing::debug!(%error, "连接 HTTP 插件上游失败");
                return empty(StatusCode::BAD_GATEWAY);
            }
            Err(_) => return empty(StatusCode::GATEWAY_TIMEOUT),
        };
        let request = request.map(|body| StreamBody {
            body,
            _driver: None,
        });
        let mut response = match timeout(RESPONSE_HEAD_TIMEOUT, sender.send_request(request)).await
        {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return empty(StatusCode::BAD_GATEWAY),
            Err(_) => return empty(StatusCode::GATEWAY_TIMEOUT),
        };
        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            || headers::strip_hop(response.headers_mut()).is_err()
        {
            return empty(StatusCode::BAD_GATEWAY);
        }
        response.map(|body| {
            Body::new(StreamBody {
                body,
                _driver: Some(driver),
            })
        })
    }

    async fn dial(&self) -> Result<(client::SendRequest<StreamBody>, Driver)> {
        let tcp = TcpStream::connect(self.upstream)
            .await
            .context("拨号固定上游")?;
        wire::tune_tcp(&tcp);
        let socket: Box<dyn Io> = match &self.tls {
            Some(tls) => Box::new(tls.connect(tcp).await?),
            None => Box::new(tcp),
        };
        let (sender, connection) = client::Builder::new()
            .max_headers(MAX_HEADERS)
            .max_buf_size(MAX_HEAD_BYTES)
            .handshake(TokioIo::new(socket))
            .await
            .context("建立上游 HTTP 会话")?;
        let driver = Driver(tokio::spawn(async move {
            let _ = connection.await;
        }));
        Ok((sender, driver))
    }
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    *response.version_mut() = Version::HTTP_11;
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    response
}

pub(super) struct Driver(pub(super) JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 按需转发数据帧，流结束或取消时释放上游连接
pub(super) struct StreamBody {
    pub(super) body: Incoming,
    pub(super) _driver: Option<Driver>,
}

impl HttpBody for StreamBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match Pin::new(&mut self.body).poll_frame(context) {
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => Poll::Ready(None),
            result => result,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
