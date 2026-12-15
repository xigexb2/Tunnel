//! 固定目标探测与业务使用同一条直连或提供端拨号路径。

use super::HealthSnapshot;
use crate::{
    direct::direct_tcp,
    public_ingress::{origin_tls, work::tcp_mapping},
    relay::lifetime,
    work::probe_work,
};
use http_body_util::Empty;
use hyper::{
    Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{CONNECTION, HOST},
};
use hyper_util::rt::TokioIo;
use std::borrow::Cow;
use tokio::io::{duplex, split};
use tunnel_protocol::proxy_protocol::LOCAL_PROBE;
use tunnel_session::State;
use tunnel_storage::{
    Mapping, PublicHealthCheck, PublicHealthKind, PublicKind, PublicRoute, PublicRouteConfig,
    SERVER_PROVIDER, WebOrigin,
};

const MAX_RESPONSE_HEAD: usize = 16 * 1024;
const MAX_RESPONSE_HEADERS: usize = 64;

impl HealthSnapshot {
    pub(crate) fn record(
        &mut self,
        check: &PublicHealthCheck,
        result: Result<Option<StatusCode>, ProbeError>,
    ) {
        self.checked_at_ms = Some(tunnel_session::history::now_ms());
        match result {
            Ok(status) => {
                self.status = "healthy";
                self.consecutive_failures = 0;
                self.reason = None;
                self.http_status = status.map(|status| status.as_u16());
            }
            Err(error) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.status = if self.consecutive_failures >= check.failure_threshold {
                    "unhealthy"
                } else {
                    "degraded"
                };
                let (reason, status) = error.diagnostic();
                self.reason = Some(reason);
                self.http_status = status;
            }
        }
    }
}

pub(crate) enum ProbeError {
    Timeout,
    Backend,
    HttpResponse,
    HttpStatus(StatusCode),
}

impl ProbeError {
    fn diagnostic(self) -> (&'static str, Option<u16>) {
        match self {
            Self::Timeout => ("timeout", None),
            Self::Backend => ("backend_connection_failed", None),
            Self::HttpResponse => ("invalid_http_response", None),
            Self::HttpStatus(status) => ("unexpected_http_status", Some(status.as_u16())),
        }
    }
}

/// 探测沿用实际成员的拨号地址和证书身份，固定 Host 只覆盖 HTTP 请求头。
pub(super) async fn probe_public(
    state: &State,
    route: &PublicRoute,
    index: usize,
    check: &PublicHealthCheck,
) -> Result<Option<StatusCode>, ProbeError> {
    let mut mapping = tcp_mapping(route, route.config.member(index));
    mapping.proxy_protocol = route.config.proxy_protocol;
    if route.config.kind != PublicKind::Http {
        return probe(state, &mapping, check, None).await;
    }
    let origin = WebOrigin::parse(&mapping.target).map_err(|_| ProbeError::Backend)?;
    let tls_host = origin_tls::tls_host(&origin, &route.config);
    mapping.target = origin.endpoint;
    let target = origin.authority.as_deref().unwrap_or(&mapping.target);
    let host = probe_host(&route.config, target);
    let web = ProbeOrigin { host, tls_host };
    probe(state, &mapping, check, Some(web)).await
}

/// 探测没有来访请求，使用已登记的具体域名模拟入口 Host，通配域名回退到所选成员。
fn probe_host<'a>(config: &'a PublicRouteConfig, target: &'a str) -> Cow<'a, str> {
    if let Some(host) = config.fixed_request_host() {
        return Cow::Borrowed(host);
    }
    let mode = config
        .web_proxy
        .as_ref()
        .and_then(|options| options.host_mode.as_deref());
    if config.host.starts_with("*.") || !matches!(mode, Some("original" | "domain")) {
        return Cow::Borrowed(target);
    }
    let default = if config.web_tls { 443 } else { 80 };
    if mode == Some("original")
        && let Some(port) = config.listen_port
        && port != default
    {
        return Cow::Owned(format!("{}:{port}", config.host));
    }
    Cow::Borrowed(&config.host)
}

pub(crate) struct ProbeOrigin<'a> {
    host: Cow<'a, str>,
    tls_host: Option<String>,
}

pub(crate) async fn probe(
    state: &State,
    mapping: &Mapping,
    check: &PublicHealthCheck,
    web: Option<ProbeOrigin<'_>>,
) -> Result<Option<StatusCode>, ProbeError> {
    let origin = web.unwrap_or(ProbeOrigin {
        host: Cow::Borrowed(&mapping.target),
        tls_host: None,
    });
    if mapping.provider == SERVER_PROVIDER {
        let proxy = mapping
            .proxy_protocol
            .map(|version| (version, LOCAL_PROBE, LOCAL_PROBE));
        let stream = direct_tcp(&mapping.target, proxy)
            .await
            .map_err(|_| ProbeError::Backend)?;
        return match check.kind {
            PublicHealthKind::Tcp => Ok(None),
            PublicHealthKind::Http => probe_http(stream, origin, check).await.map(Some),
        };
    }
    let addresses = mapping.proxy_protocol.map(|_| (LOCAL_PROBE, LOCAL_PROBE));
    let (bound, _) = probe_work(state, mapping, addresses)
        .await
        .map_err(|_| ProbeError::Backend)?;
    if check.kind == PublicHealthKind::Tcp {
        return Ok(None);
    }
    let (stream, bridge) = duplex(MAX_RESPONSE_HEAD);
    let (read, write) = split(bridge);
    let response = probe_http(stream, origin, check);
    tokio::pin!(response);
    tokio::select! {
        biased;
        _ = bound.device_use.cancelled() => Err(ProbeError::Backend),
        _ = tokio::time::sleep(lifetime(bound.expires)) => Err(ProbeError::Backend),
        status = &mut response => status.map(Some),
        _ = tunnel_transport::stream_bridge_metered(bound.socket, read, write, |_| {}, |_| {}) => {
            // 桥已关闭输入端，但完整响应头可能仍在缓冲区中。
            response.await.map(Some)
        }
    }
}

async fn probe_http(
    stream: impl tunnel_transport::Io + 'static,
    origin: ProbeOrigin<'_>,
    check: &PublicHealthCheck,
) -> Result<StatusCode, ProbeError> {
    // 探测路径是源站绝对路径，独立于业务请求的路径重写。
    let mut request = Request::get(check.path.as_deref().unwrap_or("/"))
        .header(HOST, origin.host.as_ref())
        .header(CONNECTION, "close");
    for (name, value) in &check.headers {
        request = request.header(name, value);
    }
    let request = request
        .body(Empty::<Bytes>::new())
        .map_err(|_| ProbeError::HttpResponse)?;
    // 此处与工作桥同时推进，握手及请求均受外层探测时限和撤权信号控制。
    let stream = origin_tls::wrap(stream, origin.tls_host)
        .await
        .map_err(|_| ProbeError::Backend)?;
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(MAX_RESPONSE_HEAD)
        .max_headers(MAX_RESPONSE_HEADERS)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| ProbeError::HttpResponse)?;
    let response = sender.send_request(request);
    tokio::pin!(response);
    // 只确认最终响应头；丢弃连接驱动立即关闭探测链路。
    let response = tokio::select! {
        biased;
        result = &mut response => result,
        _ = connection => response.await,
    }
    .map_err(|_| ProbeError::HttpResponse)?;
    let status = response.status();
    if status.is_success() {
        Ok(status)
    } else {
        Err(ProbeError::HttpStatus(status))
    }
}
