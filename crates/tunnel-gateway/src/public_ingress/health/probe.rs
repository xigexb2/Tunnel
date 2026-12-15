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
    header::{
        CONNECTION, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_KEY,
        SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
    },
};
use hyper_util::rt::TokioIo;
use std::borrow::Cow;
use tokio::io::{duplex, split};
use tokio_tungstenite::tungstenite::handshake::{client::generate_key, derive_accept_key};
use tunnel_protocol::proxy_protocol::LOCAL_PROBE;
use tunnel_session::State;
use tunnel_storage::{
    Mapping, PublicHealthCheck, PublicHealthKind, PublicKind, PublicRoute, PublicRouteConfig,
    PublicSocketProtocol, SERVER_PROVIDER, WebOrigin,
};

const MAX_RESPONSE_HEAD: usize = 16 * 1024;
const MAX_RESPONSE_HEADERS: usize = 64;

impl HealthSnapshot {
    pub(crate) fn record(
        &mut self,
        check: &PublicHealthCheck,
        result: Result<Option<StatusCode>, ProbeError>,
        elapsed: std::time::Duration,
    ) {
        self.checked_at_ms = Some(tunnel_session::history::now_ms());
        // 配置上限以整毫秒计，向上取整避免掩盖不足一毫秒的超限。
        let latency = elapsed.as_nanos().div_ceil(1_000_000).min(u32::MAX as u128) as u32;
        self.latency_ms = Some(latency);
        let result = result.and_then(|code| {
            if check.max_latency_ms.is_some_and(|max| latency > max) {
                Err(ProbeError::Slow(code))
            } else {
                Ok(code)
            }
        });
        match result {
            Ok(status) => {
                self.consecutive_failures = 0;
                self.consecutive_successes = self.consecutive_successes.saturating_add(1);
                self.http_status = status.map(|status| status.as_u16());
                // 故障目标在恢复确认期内继续隔离，避免间歇性成功导致流量反复切换。
                if self.status == "unhealthy"
                    && self.consecutive_successes < check.recovery_threshold
                {
                    self.reason = Some("recovering");
                } else {
                    self.status = "healthy";
                    self.reason = None;
                }
            }
            Err(error) => {
                self.consecutive_successes = 0;
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.status = if self.status == "unhealthy"
                    || self.consecutive_failures >= check.failure_threshold
                {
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
    Tls,
    UdpResponse,
    WebSocketUpgrade,
    HttpResponse,
    HttpStatus(StatusCode),
    Slow(Option<StatusCode>),
    Body(StatusCode, &'static str),
}

impl ProbeError {
    fn diagnostic(self) -> (&'static str, Option<u16>) {
        match self {
            Self::Slow(status) => ("response_too_slow", status.map(|s| s.as_u16())),
            Self::Body(status, reason) => (reason, Some(status.as_u16())),
            Self::Timeout => ("timeout", None),
            Self::Backend => ("backend_connection_failed", None),
            Self::Tls => ("tls_handshake_failed", None),
            Self::UdpResponse => ("udp_response_mismatch", None),
            Self::WebSocketUpgrade => ("invalid_websocket_upgrade", Some(101)),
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
    if route.config.kind.is_socket()
        && route.config.targets[index].protocol == PublicSocketProtocol::Udp
    {
        mapping.kind = tunnel_protocol::Kind::Udp.name().into();
    }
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
    if check.kind == PublicHealthKind::Udp {
        return super::udp::probe(state, mapping, check).await;
    }
    let mut origin = web.unwrap_or(ProbeOrigin {
        host: Cow::Borrowed(&mapping.target),
        tls_host: None,
    });
    // HTTP 沿用回源 URL 的加密设置。显式探测协议独立于入口，校验名只影响 TLS。
    origin.tls_host = match check.kind {
        PublicHealthKind::Http => origin.tls_host,
        PublicHealthKind::Tls | PublicHealthKind::Https | PublicHealthKind::Wss => {
            let (host, _) = mapping.target.rsplit_once(':').ok_or(ProbeError::Backend)?;
            Some(
                check
                    .server_name
                    .clone()
                    .or(origin.tls_host)
                    .unwrap_or_else(|| host.trim_matches(['[', ']']).to_owned()),
            )
        }
        _ => None,
    };
    if mapping.provider == SERVER_PROVIDER {
        let proxy = mapping
            .proxy_protocol
            .map(|version| (version, LOCAL_PROBE, LOCAL_PROBE));
        let stream = direct_tcp(&mapping.target, proxy)
            .await
            .map_err(|_| ProbeError::Backend)?;
        return probe_stream(stream, origin, check).await;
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
    let response = probe_stream(stream, origin, check);
    tokio::pin!(response);
    tokio::select! {
        biased;
        _ = bound.device_use.cancelled() => Err(ProbeError::Backend),
        _ = tokio::time::sleep(lifetime(bound.expires)) => Err(ProbeError::Backend),
        status = &mut response => status,
        _ = tunnel_transport::stream_bridge_metered(bound.socket, read, write, |_| {}, |_| {}) => {
            // 桥已关闭输入端，但完整响应头可能仍在缓冲区中。
            response.await
        }
    }
}

async fn probe_stream(
    stream: impl tunnel_transport::Io + 'static,
    origin: ProbeOrigin<'_>,
    check: &PublicHealthCheck,
) -> Result<Option<StatusCode>, ProbeError> {
    if check.kind == PublicHealthKind::Tcp {
        return Ok(None);
    }
    if check.kind == PublicHealthKind::Tls {
        let name = origin.tls_host.ok_or(ProbeError::Tls)?;
        origin_tls::verify(stream, name)
            .await
            .map_err(|_| ProbeError::Tls)?;
        return Ok(None);
    }
    // 探测路径是源站绝对路径，独立于业务请求的路径重写。
    let mut request =
        Request::get(check.path.as_deref().unwrap_or("/")).header(HOST, origin.host.as_ref());
    if check.method.as_deref() == Some("HEAD") {
        request = request.method(hyper::Method::HEAD);
    }
    if check.has_body_conditions() {
        request = request.header(hyper::header::ACCEPT_ENCODING, "identity");
    }
    let key = matches!(check.kind, PublicHealthKind::Ws | PublicHealthKind::Wss).then(generate_key);
    request = if let Some(key) = &key {
        request
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header(SEC_WEBSOCKET_VERSION, "13")
            .header(SEC_WEBSOCKET_KEY, key)
    } else {
        request.header(CONNECTION, "close")
    };
    for (name, value) in &check.headers {
        request = request.header(name, value);
    }
    let request = request
        .body(Empty::<Bytes>::new())
        .map_err(|_| ProbeError::HttpResponse)?;
    // 此处与工作桥同时推进，握手及请求均受外层探测时限和撤权信号控制。
    let stream = origin_tls::wrap(stream, origin.tls_host)
        .await
        .map_err(|_| ProbeError::Tls)?;
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(MAX_RESPONSE_HEAD)
        .max_headers(MAX_RESPONSE_HEADERS)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| ProbeError::HttpResponse)?;
    // 响应正文也依赖连接驱动，整个检查受外层统一时限约束。
    let inspect = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| ProbeError::HttpResponse)?;
        inspect_response(response, key, check).await
    };
    tokio::pin!(inspect);
    tokio::select! {
        biased;
        result = &mut inspect => result,
        _ = connection => inspect.await,
    }
}

async fn inspect_response(
    response: hyper::Response<hyper::body::Incoming>,
    key: Option<String>,
    check: &PublicHealthCheck,
) -> Result<Option<StatusCode>, ProbeError> {
    let status = response.status();
    if let Some(key) = key {
        if status != StatusCode::SWITCHING_PROTOCOLS {
            return Err(ProbeError::HttpStatus(status));
        }
        if !valid_upgrade(response.headers(), &key) {
            return Err(ProbeError::WebSocketUpgrade);
        }
    } else {
        let accepted = if check.expected_statuses.is_empty() {
            status.is_success() || status.is_redirection()
        } else {
            check.expected_statuses.contains(&status.as_u16())
        };
        if !accepted {
            return Err(ProbeError::HttpStatus(status));
        }
        if check.has_body_conditions() {
            super::response::inspect(response, check).await?;
        }
    }
    Ok(Some(status))
}

/// 校验本次随机握手的响应。探测未提出扩展和子协议，服务端不能单方面启用。
fn valid_upgrade(headers: &hyper::HeaderMap, key: &str) -> bool {
    let expected = derive_accept_key(key.as_bytes());
    let mut accept = headers.get_all(SEC_WEBSOCKET_ACCEPT).iter();
    let mut upgrade = headers.get_all(UPGRADE).iter();
    let connection_upgrade = headers.get_all(CONNECTION).iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
    });
    connection_upgrade
        && accept
            .next()
            .is_some_and(|value| value.as_bytes() == expected.as_bytes())
        && accept.next().is_none()
        && upgrade
            .next()
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && upgrade.next().is_none()
        && !headers.contains_key(SEC_WEBSOCKET_PROTOCOL)
        && !headers.contains_key(SEC_WEBSOCKET_EXTENSIONS)
}
