//! HTTP/1 每跳独立校验帧边界、请求目标和 WebSocket 升级。

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::{
    Method, Request, StatusCode, Version,
    body::{Body, Incoming},
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
use std::net::SocketAddr;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tunnel_protocol::{endpoint_ingress::Kind, http_headers::hooks::HEADER_PREFIX};

use crate::security;

/// 只有对端正确响应这一请求的随机密钥后，才允许转发 WebSocket 帧。
pub(super) struct Upgrade {
    expected: String,
    protocols: Vec<String>,
}

fn single<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().context("HTTP 字段缺失")?.to_str()?;
    ensure!(values.next().is_none(), "HTTP 字段重复");
    Ok(value)
}

pub(super) fn prepare(
    request: &mut Request<Incoming>,
    host: &str,
    prefix: &str,
    kind: Kind,
    peer: SocketAddr,
) -> Result<Option<Upgrade>, StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    let uri = request.uri();
    if request.method() == Method::CONNECT || uri.scheme().is_some() || uri.authority().is_some() {
        return Err(bad);
    }
    security::validate_route_path(uri.path(), prefix).map_err(|_| StatusCode::NOT_FOUND)?;
    let headers = request.headers();
    let raw_host = single(headers, "host").map_err(|_| bad)?;
    security::validate_host(raw_host, host).map_err(|_| StatusCode::MISDIRECTED_REQUEST)?;
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
        return Err(bad);
    }
    if headers.contains_key(header::EXPECT)
        && !single(headers, "expect").is_ok_and(|value| value.eq_ignore_ascii_case("100-continue"))
    {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    let upgrade = if headers.contains_key(header::UPGRADE) {
        Some(handshake(request).map_err(|_| bad)?)
    } else {
        if matches!(kind, Kind::Ws | Kind::Wss) {
            return Err(StatusCode::UPGRADE_REQUIRED);
        }
        None
    };
    let headers = request.headers_mut();
    strip(headers, upgrade.is_some(), true).map_err(|_| bad)?;
    // 来源信息只取监听套接字观察结果，不继承公网请求中的转发链。
    let untrusted = headers
        .keys()
        .filter(|name| {
            *name == header::FORWARDED
                || name.as_str() == "x-real-ip"
                || name.as_str().starts_with("x-forwarded-")
        })
        .cloned()
        .collect::<Vec<_>>();
    for key in untrusted {
        headers.remove(key);
    }
    headers.remove(header::EXPECT);
    headers.insert("x-forwarded-host", headers[header::HOST].clone());
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(&peer.ip().to_string()).map_err(|_| bad)?,
    );
    let scheme = if matches!(kind, Kind::Https | Kind::Wss) {
        "https"
    } else {
        "http"
    };
    headers.insert("x-forwarded-proto", HeaderValue::from_static(scheme));
    if upgrade.is_none() {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    Ok(upgrade)
}

fn handshake(request: &Request<Incoming>) -> Result<Upgrade> {
    let headers = request.headers();
    ensure!(
        request.method() == Method::GET
            && request.version() == Version::HTTP_11
            && request.body().is_end_stream()
            && !headers.contains_key(header::TRANSFER_ENCODING)
            && single(headers, "sec-websocket-version")? == "13",
        "WebSocket 请求方法、版本或消息体无效"
    );
    let key = single(headers, "sec-websocket-key")?.as_bytes();
    let mut nonce = [0_u8; 16];
    ensure!(
        key.len() == 24 && STANDARD.decode_slice(key, &mut nonce).ok() == Some(16),
        "WebSocket 密钥无效"
    );
    let mut protocols = Vec::new();
    for value in headers.get_all("sec-websocket-protocol") {
        for protocol in value.to_str()?.split(',').map(str::trim) {
            ensure!(
                !protocol.is_empty() && protocols.len() < 64,
                "WebSocket 子协议无效"
            );
            protocols.push(protocol.to_owned());
        }
    }
    Ok(Upgrade {
        expected: derive_accept_key(key),
        protocols,
    })
}

pub(super) fn response(headers: &mut HeaderMap, upgrade: Option<&Upgrade>) -> Result<()> {
    if let Some(upgrade) = upgrade {
        ensure!(
            !headers.contains_key(header::TRANSFER_ENCODING)
                && !headers.contains_key(header::CONTENT_LENGTH)
                && single(headers, "sec-websocket-accept")? == upgrade.expected,
            "WebSocket 升级响应密钥或帧边界无效"
        );
        if headers.contains_key("sec-websocket-protocol") {
            let selected = single(headers, "sec-websocket-protocol")?;
            ensure!(
                upgrade
                    .protocols
                    .iter()
                    .any(|protocol| protocol == selected),
                "WebSocket 上游选择了未提供的子协议"
            );
        }
    }
    strip(headers, upgrade.is_some(), false)
}

/// 传输编码已由 Hyper 解码。移除逐跳头及 Connection 指定的字段后重新封帧。
fn strip(headers: &mut HeaderMap, upgrade: bool, request: bool) -> Result<()> {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        ensure!(
            single(headers, "transfer-encoding")?.eq_ignore_ascii_case("chunked")
                && !headers.contains_key(header::CONTENT_LENGTH),
            "传输编码无效"
        );
    }
    let mut nominated = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        for name in value.to_str()?.split(',').map(str::trim) {
            ensure!(nominated.len() < 64, "Connection 字段过多");
            let name = HeaderName::from_bytes(name.as_bytes())?;
            ensure!(
                !matches!(
                    name,
                    header::HOST
                        | header::AUTHORIZATION
                        | header::COOKIE
                        | header::TRANSFER_ENCODING
                        | header::CONTENT_LENGTH
                        | header::EXPECT
                ) && !name.as_str().starts_with("sec-websocket-"),
                "禁止屏蔽路由、帧边界或认证字段"
            );
            nominated.push(name);
        }
    }
    // 普通响应允许通告可用的升级协议，但不得将逐跳通告转发给下游。
    if request || upgrade {
        ensure!(
            nominated.contains(&header::UPGRADE) == upgrade
                && headers.contains_key(header::UPGRADE) == upgrade,
            "升级声明不一致"
        );
    }
    if upgrade {
        ensure!(
            single(headers, "upgrade")?.eq_ignore_ascii_case("websocket"),
            "只允许 WebSocket 升级"
        );
    }
    nominated.extend(
        headers
            .keys()
            .filter(|name| name.as_str().starts_with(HEADER_PREFIX))
            .cloned(),
    );
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        header::PROXY_AUTHORIZATION,
        header::PROXY_AUTHENTICATE,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ] {
        headers.remove(name);
    }
    if upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    Ok(())
}
