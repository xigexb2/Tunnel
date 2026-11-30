//! 校验目标格式和逐跳头，使用 Hyper 重新编码每一跳的帧边界

use anyhow::{Context, Result, ensure};
use hyper::http::uri::Authority;
use hyper::{
    Method, Request, StatusCode,
    body::Incoming,
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
use std::collections::BTreeMap;

const MAX_OVERRIDES: usize = 32;
const MAX_OVERRIDE_BYTES: usize = 8192;

pub(super) fn host_value(source: &str) -> Result<HeaderValue> {
    let authority = source.parse::<Authority>().context("HTTP Host 格式无效")?;
    ensure!(
        !authority.host().is_empty()
            && !source.contains('@')
            && authority.port().is_none_or(|port| port.as_u16() != 0),
        "HTTP Host 必须为主机或主机加端口"
    );
    Ok(HeaderValue::from_str(source)?)
}

pub(super) fn overrides(source: &BTreeMap<String, String>) -> Result<HeaderMap> {
    ensure!(
        source.len() <= MAX_OVERRIDES,
        "HTTP 插件最多可改写 {MAX_OVERRIDES} 个请求头"
    );
    let mut bytes = 0usize;
    let mut headers = HeaderMap::new();
    for (name, value) in source {
        bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
        ensure!(
            bytes <= MAX_OVERRIDE_BYTES,
            "HTTP 插件的请求头改写超过 8 KiB"
        );
        let name = HeaderName::from_bytes(name.as_bytes()).context("HTTP 插件的改写字段名无效")?;
        ensure!(
            !hop(&name)
                && !protected(&name)
                && !forwarding(&name)
                && !name.as_str().starts_with("sec-websocket-"),
            "HTTP 插件不能改写认证、路由、来源或连接字段"
        );
        let value = HeaderValue::from_str(value).context("HTTP 插件的改写字段值无效")?;
        ensure!(
            headers.insert(name, value).is_none(),
            "HTTP 插件的改写字段名重复"
        );
    }
    Ok(headers)
}

pub(super) fn prepare_request(
    request: &mut Request<Incoming>,
    rewrite_host: Option<&HeaderValue>,
    overrides: &HeaderMap,
) -> Result<(), StatusCode> {
    if request.method() == Method::CONNECT || request.headers().contains_key(header::UPGRADE) {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let target = request.uri();
    if target.scheme().is_some()
        || target.authority().is_some()
        || !target.path().starts_with('/')
        || target.path().starts_with("//")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let headers = request.headers_mut();
    if headers.contains_key(header::EXPECT) {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    let mut hosts = headers.get_all(header::HOST).iter();
    if !hosts
        .next()
        .is_some_and(|value| value.to_str().is_ok_and(|host| host_value(host).is_ok()))
        || hosts.next().is_some()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    strip_hop(headers).map_err(|_| StatusCode::BAD_REQUEST)?;
    let source: Vec<_> = headers
        .keys()
        .filter(|name| forwarding(name))
        .cloned()
        .collect();
    for name in source {
        headers.remove(name);
    }
    if let Some(host) = rewrite_host {
        headers.insert(header::HOST, host.clone());
    }
    for (name, value) in overrides {
        headers.insert(name, value.clone());
    }
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    Ok(())
}

pub(in crate::plugins) fn strip_hop(headers: &mut HeaderMap) -> Result<()> {
    let mut encodings = headers.get_all(header::TRANSFER_ENCODING).iter();
    ensure!(
        encodings.next().is_none_or(|encoding| {
            encoding.as_bytes().eq_ignore_ascii_case(b"chunked")
                && !headers.contains_key(header::CONTENT_LENGTH)
        }) && encodings.next().is_none(),
        "HTTP 插件仅支持独立的分块传输编码"
    );
    let mut nominated = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        for name in value.to_str()?.split(',').map(str::trim) {
            ensure!(nominated.len() < 64, "HTTP Connection 字段超过上限");
            let name = HeaderName::from_bytes(name.as_bytes())?;
            ensure!(!protected(&name), "HTTP Connection 不能覆盖边界或认证字段");
            nominated.push(name);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ] {
        headers.remove(name);
    }
    Ok(())
}

fn protected(name: &HeaderName) -> bool {
    matches!(
        *name,
        header::HOST
            | header::CONTENT_LENGTH
            | header::TRANSFER_ENCODING
            | header::AUTHORIZATION
            | header::COOKIE
            | header::EXPECT
    )
}

fn hop(name: &HeaderName) -> bool {
    matches!(
        *name,
        header::CONNECTION
            | header::PROXY_AUTHENTICATE
            | header::PROXY_AUTHORIZATION
            | header::TE
            | header::TRAILER
            | header::TRANSFER_ENCODING
            | header::UPGRADE
    ) || matches!(name.as_str(), "keep-alive" | "proxy-connection")
}

fn forwarding(name: &HeaderName) -> bool {
    *name == header::FORWARDED || name == "x-real-ip" || name.as_str().starts_with("x-forwarded-")
}
