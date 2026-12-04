//! HTTP 主机、路径和逐跳头使用同一组入口边界

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::{
    Method, Request, StatusCode, Version,
    body::Body,
    header::{
        AUTHORIZATION, CONNECTION, CONTENT_LENGTH, EXPECT, FORWARDED, HOST, HeaderMap, HeaderName,
        HeaderValue, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING,
        UPGRADE,
    },
    http::uri::Authority,
};
use std::{collections::BTreeMap, net::SocketAddr};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tunnel_protocol::http_headers;
use tunnel_storage::{PublicRouteConfig, normalize_public_host};

pub(super) fn authority<B>(request: &mut Request<B>, secure: bool) -> Result<String> {
    ensure!(
        request.headers().get_all(HOST).iter().count() <= 1,
        "HTTP Host 重复"
    );
    if matches!(request.version(), Version::HTTP_2 | Version::HTTP_3) {
        let expected_scheme = if secure { "https" } else { "http" };
        ensure!(
            request.uri().scheme_str() == Some(expected_scheme),
            "请求 scheme 与接入入口不匹配"
        );
        let authority = request.uri().authority().context("请求缺少 :authority")?;
        let host = normalize_public_host(parse_authority(authority)?)?;
        if let Some(value) = request.headers().get(HOST) {
            let provided = Authority::try_from(value.as_bytes())?;
            ensure!(
                host == normalize_public_host(parse_authority(&provided)?)?
                    && authority.port_u16() == provided.port_u16(),
                "Host 与 :authority 不一致"
            );
        }
        let host_value = HeaderValue::from_str(authority.as_str())?;
        request.headers_mut().insert(HOST, host_value);
        return Ok(host);
    }
    ensure!(
        request.uri().authority().is_none() && request.uri().scheme().is_none(),
        "HTTP 反向代理只接受原点形式请求目标"
    );
    let host = request.headers().get(HOST).context("HTTP 请求缺少 Host")?;
    let authority = Authority::try_from(host.as_bytes())?;
    normalize_public_host(parse_authority(&authority)?)
}

fn parse_authority(authority: &Authority) -> Result<&str> {
    let input = authority.as_str();
    ensure!(
        !input.contains(['@', '%']),
        "HTTP 主机不可携带用户信息或编码"
    );
    let host = authority.host();
    ensure!(
        host.len() == input.len() || authority.port_u16().is_some_and(|port| port != 0),
        "HTTP 主机的端口无效"
    );
    Ok(host)
}

/// 路由对普通字符使用一次解码，拒绝可能改变路径层次的编码
pub(super) fn canonical_path(path: &str) -> Result<String> {
    if path == "*" {
        return Ok("/".into());
    }
    ensure!(
        path.starts_with('/') && path.len() <= 4096,
        "HTTP 路由路径无效"
    );
    let mut output = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        let decoded = if byte == b'%' {
            let high = bytes.next().and_then(hex).context("无效的路径编码")?;
            let low = bytes.next().and_then(hex).context("无效的路径编码")?;
            let decoded = (high << 4) | low;
            ensure!(
                decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'_' | b'.' | b'~'),
                "路径仅允许编码非保留字符"
            );
            decoded
        } else {
            ensure!(
                byte != b'\\' && !byte.is_ascii_control(),
                "路径包含非法分隔符"
            );
            byte
        };
        output.push(decoded);
    }
    let path = String::from_utf8(output)?;
    ensure!(
        !path.contains("//") && !path.split('/').any(|part| matches!(part, "." | "..")),
        "路径包含歧义层次"
    );
    Ok(path)
}

fn hex(digit: u8) -> Option<u8> {
    (digit as char).to_digit(16).map(|value| value as u8)
}

pub(super) fn inspect_request<B: Body>(
    request: &Request<B>,
) -> std::result::Result<Option<String>, StatusCode> {
    let headers = request.headers();
    let bad = StatusCode::BAD_REQUEST;
    if headers.get_all(AUTHORIZATION).iter().count() > 1 {
        return Err(bad);
    }
    if headers.contains_key(EXPECT)
        && (headers.get_all(EXPECT).iter().count() != 1
            || !headers[EXPECT]
                .as_bytes()
                .eq_ignore_ascii_case(b"100-continue"))
    {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    supported_transfer(headers).map_err(|_| bad)?;
    let websocket = is_websocket(headers).map_err(|_| bad)?;
    if !websocket {
        return Ok(None);
    }
    if request.method() != Method::GET
        || request.version() != Version::HTTP_11
        || !request.body().is_end_stream()
        || headers
            .get_all("sec-websocket-version")
            .iter()
            .map(HeaderValue::as_bytes)
            .ne([b"13".as_slice()])
    {
        return Err(bad);
    }
    let mut keys = headers.get_all("sec-websocket-key").iter();
    let key = keys.next().ok_or(bad)?.as_bytes();
    let mut nonce = [0; 16];
    if keys.next().is_some()
        || key.len() != 24
        || STANDARD.decode_slice(key, &mut nonce).ok() != Some(nonce.len())
    {
        return Err(bad);
    }
    Ok(Some(derive_accept_key(key)))
}

pub(super) fn supported_transfer(headers: &HeaderMap) -> Result<()> {
    let mut transfer = headers.get_all(TRANSFER_ENCODING).iter();
    if let Some(value) = transfer.next() {
        ensure!(
            value.as_bytes().eq_ignore_ascii_case(b"chunked") && transfer.next().is_none(),
            "HTTP 仅支持 chunked 传输编码"
        );
    }
    Ok(())
}

pub(super) fn is_websocket(headers: &HeaderMap) -> Result<bool> {
    let names = connection_names(headers)?;
    let has_token = names.contains(&UPGRADE);
    let mut upgrade = headers.get_all(UPGRADE).iter();
    match upgrade.next() {
        None => {
            ensure!(!has_token, "升级请求缺少 Upgrade");
            Ok(false)
        }
        Some(value) => {
            ensure!(
                has_token
                    && value.as_bytes().eq_ignore_ascii_case(b"websocket")
                    && upgrade.next().is_none(),
                "HTTP 仅支持显式 WebSocket 升级"
            );
            ensure!(
                names.iter().all(|name| !websocket_header(name)),
                "Connection 不可屏蔽 WebSocket 握手字段"
            );
            Ok(true)
        }
    }
}

pub(super) fn prepare_request(
    headers: &mut HeaderMap,
    config: &PublicRouteConfig,
    websocket: bool,
    source: SocketAddr,
    secure: bool,
) -> Result<HeaderMap> {
    let original_host = headers.get(HOST).cloned().context("缺少 HTTP Host")?;
    strip_connection_headers(headers)?;
    let untrusted = headers
        .keys()
        .filter(|name| forwarding_header(name) || hook_header(name))
        .cloned()
        .collect::<Vec<_>>();
    for name in untrusted {
        headers.remove(name);
    }
    let mut request_rules =
        http_headers::resolve(&config.request_header_rules, headers, Some(source))?;
    strip_hook_headers(&mut request_rules);
    let response_rules =
        http_headers::resolve(&config.response_header_rules, headers, Some(source))?;
    headers.insert("x-forwarded-host", original_host.clone());
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(&source.ip().to_string())?,
    );
    headers.insert(
        "x-forwarded-proto",
        HeaderValue::from_static(if secure { "https" } else { "http" }),
    );
    headers.insert(
        HOST,
        config
            .rewrite_host
            .as_ref()
            .map(|host| HeaderValue::from_str(host))
            .transpose()?
            .unwrap_or(original_host),
    );
    apply_overrides(headers, &config.request_headers)?;
    http_headers::apply(headers, request_rules);
    if websocket {
        set_upgrade(headers);
    } else {
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
    }
    Ok(response_rules)
}

pub(super) fn prepare_response(
    headers: &mut HeaderMap,
    config: &PublicRouteConfig,
    websocket: bool,
    mut rules: HeaderMap,
) -> Result<()> {
    supported_transfer(headers)?;
    strip_connection_headers(headers)?;
    strip_hook_headers(headers);
    strip_hook_headers(&mut rules);
    apply_overrides(headers, &config.response_headers)?;
    http_headers::apply(headers, rules);
    if websocket {
        headers.remove(CONTENT_LENGTH);
        set_upgrade(headers);
    }
    Ok(())
}

fn connection_names(headers: &HeaderMap) -> Result<Vec<HeaderName>> {
    let mut names = Vec::new();
    for value in headers.get_all(CONNECTION) {
        for name in value
            .to_str()?
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            ensure!(names.len() < 64, "Connection 声明字段超过上限");
            let name = HeaderName::from_bytes(name.as_bytes())?;
            ensure!(
                !matches!(
                    name,
                    HOST | AUTHORIZATION | CONTENT_LENGTH | TRANSFER_ENCODING
                ),
                "Connection 不可屏蔽请求路由、认证或帧边界字段"
            );
            names.push(name);
        }
    }
    Ok(names)
}

fn strip_connection_headers(headers: &mut HeaderMap) -> Result<()> {
    for header in connection_names(headers)? {
        headers.remove(header);
    }
    for header in [
        CONNECTION,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ] {
        headers.remove(header);
    }
    Ok(())
}

fn forwarding_header(name: &HeaderName) -> bool {
    *name == FORWARDED || name == "x-real-ip" || name.as_str().starts_with("x-forwarded-")
}

fn hook_header(name: &HeaderName) -> bool {
    name.as_str()
        .starts_with(crate::server_hooks::HEADER_PREFIX)
}

fn strip_hook_headers(headers: &mut HeaderMap) {
    let names = headers
        .keys()
        .filter(|name| hook_header(name))
        .cloned()
        .collect::<Vec<_>>();
    for name in names {
        headers.remove(name);
    }
}

fn websocket_header(name: &HeaderName) -> bool {
    name.as_str().starts_with("sec-websocket-")
}

fn set_upgrade(headers: &mut HeaderMap) {
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
}

/// 帧边界和真实来源不能被运行态改写，包括数据库中已有的旧配置
fn apply_overrides(headers: &mut HeaderMap, overrides: &BTreeMap<String, String>) -> Result<()> {
    for (name, value) in overrides {
        let name = HeaderName::from_bytes(name.as_bytes())?;
        if hook_header(&name) {
            // 历史规则可以继续转发，保留字段由可信钩子独占。
            continue;
        }
        ensure!(
            !matches!(
                name,
                AUTHORIZATION
                    | CONNECTION
                    | CONTENT_LENGTH
                    | EXPECT
                    | HOST
                    | PROXY_AUTHENTICATE
                    | PROXY_AUTHORIZATION
                    | TE
                    | TRAILER
                    | TRANSFER_ENCODING
                    | UPGRADE
            ) && !matches!(name.as_str(), "keep-alive" | "proxy-connection")
                && !forwarding_header(&name)
                && !websocket_header(&name),
            "禁止改写保留的 HTTP 字段"
        );
        headers.insert(name, HeaderValue::from_str(value)?);
    }
    Ok(())
}
