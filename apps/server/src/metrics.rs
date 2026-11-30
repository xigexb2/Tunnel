//! 独立 Prometheus 抓取入口与网关就绪探针

use crate::run::GatewayReadiness;
use anyhow::{Context, Result, ensure};
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, WWW_AUTHENTICATE},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use std::{
    convert::Infallible,
    fmt::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tunnel_session::{State, metrics::RuntimeMetrics};
use tunnel_transport::TransportToken;

const MAX_CONNECTIONS: usize = 64;
const MAX_PEM_FILE: u64 = 512 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const CONN_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(clap::Args)]
#[group(id = "MetricsArgs")]
pub(crate) struct Args {
    /// 独立指标抓取地址，省略时关闭；非回环地址必须使用 TLS
    #[arg(long, requires = "metrics_token_file")]
    metrics: Option<SocketAddr>,
    /// 指标专用 Bearer 口令文件，格式为 32 字节随机值的无填充 Base64URL 编码
    #[arg(long, requires = "metrics", value_name = "FILE")]
    metrics_token_file: Option<PathBuf>,
    /// 指标入口的 PEM 证书链
    #[arg(long, requires_all = ["metrics", "metrics_tls_key"], value_name = "FILE")]
    metrics_tls_cert: Option<PathBuf>,
    /// 指标入口的 PEM 私钥
    #[arg(long, requires_all = ["metrics", "metrics_tls_cert"], value_name = "FILE")]
    metrics_tls_key: Option<PathBuf>,
}

impl Args {
    pub(crate) fn address(&self) -> Option<SocketAddr> {
        self.metrics
    }

    /// 在其他服务启动前校验证书、私钥、口令及监听地址
    pub(crate) async fn bind(
        self,
        readiness: Option<GatewayReadiness>,
    ) -> Result<Option<Listener>> {
        let Some(address) = self.metrics else {
            return Ok(None);
        };
        let tls = match (self.metrics_tls_cert, self.metrics_tls_key) {
            (Some(cert), Some(key)) => Some(tls_config(&cert, &key).await?),
            _ => None,
        };
        ensure!(
            address.ip().is_loopback() || tls.is_some(),
            "指标入口绑定非回环地址时必须配置 TLS 证书和私钥"
        );
        let token_file = self.metrics_token_file.context("请配置指标口令文件")?;
        let token = TransportToken::load(&token_file)
            .await
            .context("加载指标口令文件")?;
        let socket = TcpListener::bind(address).await.context("绑定指标入口")?;
        Ok(Some(Listener {
            socket,
            token,
            tls,
            readiness,
        }))
    }
}

pub(crate) struct Listener {
    socket: TcpListener,
    token: TransportToken,
    tls: Option<TlsAcceptor>,
    readiness: Option<GatewayReadiness>,
}

struct Requests {
    state: Arc<State>,
    token: TransportToken,
    readiness: Option<GatewayReadiness>,
}

impl Listener {
    pub(crate) async fn run_optional(
        listener: Option<Self>,
        state: Arc<State>,
        shutdown: oneshot::Receiver<()>,
    ) -> Result<()> {
        match listener {
            Some(listener) => listener.run(state, shutdown).await,
            None => {
                let _ = shutdown.await;
                Ok(())
            }
        }
    }

    async fn run(self, state: Arc<State>, mut shutdown: oneshot::Receiver<()>) -> Result<()> {
        let Self {
            socket,
            token,
            tls,
            readiness,
        } = self;
        let requests = Arc::new(Requests {
            state,
            token,
            readiness,
        });
        tracing::info!(metrics = %socket.local_addr()?, tls = tls.is_some(), "指标入口已启动");
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                Some(result) = tasks.join_next() => {
                    if let Err(error) = result {
                        tracing::error!(%error, "指标连接任务异常退出");
                    }
                }
                accepted = socket.accept(), if tasks.len() < MAX_CONNECTIONS => {
                    let (stream, _) = accepted.context("接受指标连接")?;
                    tasks.spawn(handle(stream, tls.clone(), requests.clone()));
                }
            }
        }
        // 停止接收新连接，已接收的请求有两秒时间完成
        drop(socket);
        if timeout(DRAIN_TIMEOUT, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tasks.shutdown().await;
        }
        Ok(())
    }
}

async fn handle(stream: TcpStream, tls: Option<TlsAcceptor>, requests: Arc<Requests>) {
    // 总时限覆盖握手、等待请求以及写回抓取响应
    let result = timeout(CONN_TIMEOUT, async {
        match tls {
            Some(acceptor) => serve(acceptor.accept(stream).await?, requests).await,
            None => serve(stream, requests).await,
        }
    })
    .await;
    match result {
        Ok(Ok(())) => (),
        Ok(Err(error)) => tracing::debug!(%error, "指标连接已结束"),
        Err(_) => tracing::debug!("指标连接超时"),
    }
}

async fn serve(stream: impl AsyncRead + AsyncWrite + Unpin, requests: Arc<Requests>) -> Result<()> {
    let requests = service_fn(|request| {
        let requests = &requests;
        async move { Ok::<_, Infallible>(dispatch(request, requests).await) }
    });
    http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(16 * 1024)
        .max_headers(32)
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_TIMEOUT)
        .serve_connection(TokioIo::new(stream), requests)
        .await?;
    Ok(())
}

async fn dispatch(request: Request<Incoming>, requests: &Requests) -> Response<Full<Bytes>> {
    let metrics = match request.uri().path() {
        "/healthz" => false,
        "/metrics" => true,
        _ => return response(StatusCode::NOT_FOUND, Bytes::new()),
    };
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        let mut response = response(StatusCode::METHOD_NOT_ALLOWED, Bytes::new());
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    if !metrics {
        return health(requests.readiness.as_ref());
    }
    let mut auth = request.headers().get_all(AUTHORIZATION).iter();
    if !auth
        .next()
        .is_some_and(|header| requests.token.matches_bearer(header))
        || auth.next().is_some()
    {
        let mut response = response(StatusCode::UNAUTHORIZED, Bytes::new());
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return response;
    }
    let body = render(requests.state.runtime_metrics().await);
    let mut response = response(StatusCode::OK, Bytes::from(body));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

fn health(readiness: Option<&GatewayReadiness>) -> Response<Full<Bytes>> {
    let mut result = response(StatusCode::OK, Bytes::from_static(b"ok\n"));
    if let Some(lease) = readiness {
        let Some(generation) = lease.active_generation() else {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                Bytes::from_static(b"unavailable\n"),
            );
        };
        result
            .headers_mut()
            .insert("x-xigexb-gateway-generation", HeaderValue::from(generation));
    }
    result
}

fn response(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn render(metrics: RuntimeMetrics) -> String {
    let mut output = String::with_capacity(2048);
    let mut push = |name: &str, kind: &str, help: &str, value: u64| {
        // 向 String 格式化整数不会失败，指标名和说明均为固定文本
        let _ = writeln!(
            output,
            "# HELP xigexb_tunnel_{name} {help}\n# TYPE xigexb_tunnel_{name} {kind}\nxigexb_tunnel_{name} {value}"
        );
    };
    for (name, help, value) in [
        (
            "providers_online",
            "Providers with a live control connection.",
            metrics.online_providers as u64,
        ),
        (
            "work_pending",
            "Work tickets awaiting a provider connection.",
            metrics.pending_work as u64,
        ),
        (
            "routes_observed",
            "Routes with an in-memory traffic record.",
            metrics.observed_routes as u64,
        ),
        (
            "sessions_active",
            "Active sessions handled by the gateway.",
            metrics.active_sessions,
        ),
        (
            "udp_sessions_active",
            "Active UDP sessions handled by the gateway.",
            metrics.active_udp_sessions,
        ),
    ] {
        push(name, "gauge", help, value);
    }
    for (name, help, value) in [
        (
            "upload_bytes_total",
            "Upload bytes forwarded by the gateway.",
            metrics.upload_bytes,
        ),
        (
            "download_bytes_total",
            "Download bytes forwarded by the gateway.",
            metrics.download_bytes,
        ),
        (
            "upload_datagrams_total",
            "Upload datagrams forwarded by the gateway.",
            metrics.upload_datagrams,
        ),
        (
            "download_datagrams_total",
            "Download datagrams forwarded by the gateway.",
            metrics.download_datagrams,
        ),
        (
            "audit_events_dropped_total",
            "Audit events discarded when the buffer was full.",
            metrics.dropped_audit_events,
        ),
    ] {
        push(name, "counter", help, value);
    }
    output
}

async fn tls_config(certificate: &Path, key: &Path) -> Result<TlsAcceptor> {
    let chain = read_pem(certificate).await.context("读取指标证书文件")?;
    let chain = tunnel_pki::certificates(&chain).context("解析指标证书链")?;
    ensure!(chain.len() <= 8, "指标 TLS 证书链过长");
    let key = read_pem(key).await.context("读取指标私钥文件")?;
    let key = rustls_pemfile::private_key(&mut key.as_bytes())
        .context("解析指标私钥")?
        .context("指标私钥文件缺少私钥")?;
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("指标 TLS 证书与私钥不可用")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn read_pem(path: &Path) -> Result<String> {
    ensure!(
        fs::metadata(path).await?.is_file(),
        "PEM 路径必须指向普通文件"
    );
    let file = fs::File::open(path).await?;
    let metadata = file.metadata().await?;
    ensure!(metadata.is_file(), "PEM 路径必须指向普通文件");
    let mut output = String::new();
    file.take(MAX_PEM_FILE + 1)
        .read_to_string(&mut output)
        .await?;
    ensure!(output.len() as u64 <= MAX_PEM_FILE, "PEM 文件过大");
    Ok(output)
}
