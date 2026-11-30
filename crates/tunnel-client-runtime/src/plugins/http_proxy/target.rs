//! 规范化 HTTP 目标并验证 Host 与请求地址指向同一白名单条目

use super::super::proxy_targets::Key;
pub(super) use super::super::proxy_targets::Targets;
use hyper::{
    Request, Uri, Version,
    header::{self, HeaderMap, HeaderValue},
    http::uri::{Authority, Scheme},
};

pub(super) fn request_authority<B>(request: &Request<B>) -> Option<Key> {
    let uri = request.uri();
    if request.version() != Version::HTTP_11
        || uri.scheme().is_some()
        || uri.path_and_query().is_some()
        || !valid_framing(request.headers())
    {
        return None;
    }
    let key = Key::parse(uri.authority()?.as_str())?;
    (Key::parse(single_host(request.headers())?)? == key).then_some(key)
}

/// 普通代理请求必须使用 HTTP 绝对地址，上游只接收该地址的路径、查询和 Host
pub(super) fn prepare_forward<B>(request: &mut Request<B>) -> Option<Key> {
    let uri = request.uri();
    if request.version() != Version::HTTP_11 || uri.scheme() != Some(&Scheme::HTTP) {
        return None;
    }
    let authority = uri.authority()?;
    let key = parse_http_authority(authority)?;
    let supplied_host: Authority = single_host(request.headers())?.parse().ok()?;
    if parse_http_authority(&supplied_host)? != key {
        return None;
    }
    let host = HeaderValue::from_str(authority.as_str()).ok()?;
    let path = uri.path_and_query().map_or("/", |value| value.as_str());
    if path.starts_with("//") {
        return None;
    }
    let mut upstream = Uri::builder();
    upstream = if path.starts_with('?') {
        upstream.path_and_query(format!("/{path}"))
    } else {
        upstream.path_and_query(path)
    };
    *request.uri_mut() = upstream.build().ok()?;
    request.headers_mut().insert(header::HOST, host);
    Some(key)
}

fn parse_http_authority(authority: &Authority) -> Option<Key> {
    let text = authority.as_str();
    if text == authority.host() {
        Key::parse(&format!("{text}:80"))
    } else {
        Key::parse(text)
    }
}

fn single_host(headers: &HeaderMap) -> Option<&str> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let host = hosts.next()?.to_str().ok()?;
    hosts.next().is_none().then_some(host)
}

fn valid_framing(headers: &HeaderMap) -> bool {
    if [
        header::TRANSFER_ENCODING,
        header::TRAILER,
        header::EXPECT,
        header::UPGRADE,
    ]
    .iter()
    .any(|header| headers.contains_key(header))
    {
        return false;
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    lengths
        .next()
        .is_none_or(|length| length.as_bytes() == b"0")
        && lengths.next().is_none()
}
