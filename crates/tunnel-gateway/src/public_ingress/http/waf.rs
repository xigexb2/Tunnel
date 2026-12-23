//! 公网 HTTP 入口的 ModSecurity 请求和响应阶段桥接。

use anyhow::{Result, anyhow};
use hyper::{HeaderMap, body::Bytes, http::request::Parts};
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
