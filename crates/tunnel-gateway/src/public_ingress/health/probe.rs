//! 经过已认证的工作连接执行固定目标探测。

use super::HealthSnapshot;
use crate::{relay::lifetime, request_work_with_proxy};
use http_body_util::Empty;
use hyper::{
    Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{CONNECTION, HOST},
};
use hyper_util::rt::TokioIo;
use tokio::io::{duplex, split};
use tunnel_protocol::{Kind, proxy_protocol::LOCAL_PROBE};
use tunnel_session::State;
use tunnel_storage::{Mapping, PublicHealthCheck, PublicHealthKind};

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

pub(crate) async fn probe(
    state: &State,
    mapping: &Mapping,
    check: &PublicHealthCheck,
    host: Option<&str>,
) -> Result<Option<StatusCode>, ProbeError> {
    let addresses = mapping.proxy_protocol.map(|_| (LOCAL_PROBE, LOCAL_PROBE));
    let (bound, _) = request_work_with_proxy(state, mapping, Kind::Tcp, false, false, addresses)
        .await
        .map_err(|_| ProbeError::Backend)?;
    if check.kind == PublicHealthKind::Tcp {
        return Ok(None);
    }
    let (stream, bridge) = duplex(MAX_RESPONSE_HEAD);
    let (read, write) = split(bridge);
    let response = probe_http(stream, host.unwrap_or(&mapping.target), check);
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
    stream: tokio::io::DuplexStream,
    host: &str,
    check: &PublicHealthCheck,
) -> Result<StatusCode, ProbeError> {
    let mut request = Request::get(check.path.as_deref().unwrap_or("/"))
        .header(HOST, host)
        .header(CONNECTION, "close");
    for (name, value) in &check.headers {
        request = request.header(name, value);
    }
    let request = request
        .body(Empty::<Bytes>::new())
        .map_err(|_| ProbeError::HttpResponse)?;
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
