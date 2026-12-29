//! 公网 HTTP 入口的 ModSecurity 请求和响应阶段桥接。

use anyhow::{Result, anyhow};
use hyper::{
    HeaderMap, StatusCode,
    body::Bytes,
    header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue},
    http::request::Parts,
};
use std::net::SocketAddr;
use tunnel_waf::{
    Decision, Engine, Header, Request as WafRequest, Response as WafResponse, Session,
};

/// 进入上游前保留的有界 HTTP 事务上下文。
pub(super) struct Context {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) protocol: String,
    pub(super) headers: Vec<Header>,
    pub(super) body: Bytes,
    pub(super) remote_addr: String,
    pub(super) remote_port: u16,
    pub(super) server_addr: String,
    pub(super) server_port: u16,
}

impl Context {
    pub(super) fn from_parts(
        parts: &Parts,
        body: Bytes,
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        protocol: hyper::Version,
    ) -> Result<Self> {
        let headers = header_values(&parts.headers)?;
        let path = parts.uri.path_and_query().map_or_else(
            || parts.uri.path().to_owned(),
            |value| value.as_str().to_owned(),
        );
        Ok(Self {
            method: parts.method.as_str().to_owned(),
            path,
            protocol: version(protocol),
            headers,
            body,
            remote_addr: client_addr.ip().to_string(),
            remote_port: client_addr.port(),
            server_addr: server_addr.ip().to_string(),
            server_port: server_addr.port(),
        })
    }
}

impl Context {
    fn request(&self) -> WafRequest<'_> {
        WafRequest {
            method: &self.method,
            path: &self.path,
            protocol: &self.protocol,
            headers: &self.headers,
            body: &self.body,
            remote_addr: Some(&self.remote_addr),
            remote_port: Some(self.remote_port),
            server_addr: Some(&self.server_addr),
            server_port: Some(self.server_port),
            response: None,
        }
    }
}

pub(super) fn start<'a>(engine: &'a Engine, context: &Context) -> Result<Session<'a>> {
    engine.begin(&context.request())
}

pub(super) fn inspect_response(
    session: &mut Session<'_>,
    status: u16,
    protocol: &str,
    headers: &[Header],
    body: &Bytes,
) -> Result<Decision> {
    let response = WafResponse {
        status,
        protocol,
        headers,
        body,
    };
    session.inspect_response(response)
}

pub(super) fn version(value: hyper::Version) -> String {
    match value {
        hyper::Version::HTTP_09 => "HTTP/0.9",
        hyper::Version::HTTP_10 => "HTTP/1.0",
        hyper::Version::HTTP_11 => "HTTP/1.1",
        hyper::Version::HTTP_2 => "HTTP/2",
        hyper::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
    .to_owned()
}

pub(super) fn response_headers(headers: &HeaderMap) -> Result<Vec<Header>> {
    header_values(headers)
}

/// SSE 和升级响应没有可等待结束的有限响应体，不能在网关内全量缓冲。
pub(super) fn is_streaming_response(status: StatusCode, headers: &HeaderMap<HeaderValue>) -> bool {
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return true;
    }
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
}

/// 先利用可信的 Content-Length 拒绝确定超限的响应，避免无效的内存和网络读取。
pub(super) fn content_length_exceeds(headers: &HeaderMap<HeaderValue>, max_body: usize) -> bool {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|length| length > max_body as u64)
}

fn header_values(headers: &HeaderMap) -> Result<Vec<Header>> {
    headers
        .iter()
        .map(|(name, value)| {
            let value = std::str::from_utf8(value.as_bytes())
                .map_err(|error| anyhow!("HTTP 头部值不是 UTF-8: {error}"))?;
            Ok(Header {
                name: name.as_str().to_owned(),
                value: value.to_owned(),
            })
        })
        .collect()
}

/// 使用接入套接字和已选中的后端，不信任请求内自报的来源或转发头。
pub(super) struct Audit<'a> {
    connection: Option<uuid::Uuid>,
    peer: SocketAddr,
    business: &'a str,
    client: &'a str,
}

impl<'a> Audit<'a> {
    pub(super) fn new(
        work: Option<&crate::public_ingress::work::PublicStream>,
        config: &'a tunnel_storage::PublicRouteConfig,
        peer: SocketAddr,
    ) -> Self {
        Self {
            connection: work.and_then(|stream| stream.activity),
            peer,
            business: &config.label,
            client: work.map_or("尚未选定", |stream| config.member(stream.member).0),
        }
    }

    pub(super) fn event(&self, stage: &'static str, waf: &'static str, rule: &str) {
        tracing::info!(target: "tunnel_console::gateway", runtime_event = "console.step",
            connection = %self.connection.map_or_else(|| "未登记".into(), |id| id.to_string()),
            peer = %self.peer, business = self.business, client = self.client,
            waf, rule, stage, "公网业务 WAF 检查");
    }

    /// 原始规则证据可能含有请求或响应数据。只输出引擎给出的规则编号与名称。
    pub(super) fn blocked(
        &self,
        session: &Session<'_>,
        decision: &Decision,
        response: bool,
    ) -> bool {
        let (result, rules) = session.audit(decision, response);
        self.event(
            if response { "response" } else { "request" },
            result,
            &rules,
        );
        matches!(decision, Decision::Block(_))
    }
}
