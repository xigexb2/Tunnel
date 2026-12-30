//! 识别 HTTP/1 请求头、WebSocket 升级和 HTTP/2 明文连接前言。
//!
//! 创建时间：2026-12-30T12:05:09+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::Decision;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio_tungstenite::tungstenite::http::uri::Authority;

/// RFC 9113 第 3.4 节规定的客户端连接前言固定序列。
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// 单次首包识别允许的 HTTP/1 首部字段数。
const MAX_HEADERS: usize = 128;

/// 仅接受明文 HTTP/2 前言，粘连的设置帧留给下游。
pub(super) fn http2(data: &[u8]) -> Decision {
    if data.starts_with(H2_PREFACE) {
        Decision::Accept
    } else if H2_PREFACE.starts_with(data) {
        Decision::NeedMore
    } else {
        Decision::Reject
    }
}

/// 仅扫描追加部分，逐字节抵达时也只在找到首部边界后执行一次完整解析。
pub(super) fn classify(data: &[u8], previous_len: usize, websocket: bool) -> Decision {
    // 前言中间也有空行，后续字节不符时不得回退到 HTTP/1。
    if !websocket && data.starts_with(b"PRI * HTTP/2.0\r\n\r\n") {
        return http2(data);
    }
    for index in previous_len..data.len() {
        let byte = data[index];
        let after_cr = index != 0 && data[index - 1] == b'\r';
        if (byte == b'\n') != after_cr {
            return Decision::Reject;
        }
        match byte {
            b'\n' if data[..=index].ends_with(b"\r\n\r\n") => {
                // 只解析请求头，粘连的正文、下一条请求或升级后的二进制帧保持原样。
                return if valid_request(&data[..=index], websocket) {
                    Decision::Accept
                } else {
                    Decision::Reject
                };
            }
            b'\t' | b'\r' | b'\n' => {}
            _ if byte.is_ascii_control() => return Decision::Reject,
            _ => {}
        }
    }
    Decision::NeedMore
}

/// 校验请求行、主机和消息定界字段，拒绝冲突的长度声明。
fn valid_request(head: &[u8], websocket: bool) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    if !matches!(request.parse(head), Ok(httparse::Status::Complete(end)) if end == head.len()) {
        return false;
    }
    let (Some(method), Some(path)) = (request.method, request.path) else {
        return false;
    };
    if !valid_target(method, path) {
        return false;
    }
    if websocket && (request.version != Some(1) || method != "GET" || !upgrade(request.headers)) {
        return false;
    }

    let mut host = false;
    let mut framed = false;
    for header in request.headers {
        if header.name.eq_ignore_ascii_case("host") {
            if host || !valid_authority(header.value, false) {
                return false;
            }
            host = true;
        } else if header.name.eq_ignore_ascii_case("content-length") {
            if framed
                || !header.value.iter().all(u8::is_ascii_digit)
                || std::str::from_utf8(header.value)
                    .ok()
                    .and_then(|n| n.parse::<u64>().ok())
                    .is_none()
            {
                return false;
            }
            framed = true;
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            // RFC 9112 第 6.3 节要求请求的最后一层传输编码为分块编码。
            if framed || request.version != Some(1) || !chunked(header.value) {
                return false;
            }
            framed = true;
        }
    }
    request.version == Some(0) || host
}

/// 验证 RFC 6455 第 4.1 节的必需升级字段，拒绝重复密钥、版本和非空正文。
fn upgrade(headers: &[httparse::Header<'_>]) -> bool {
    let mut connection = false;
    let mut upgrade = false;
    let mut key = false;
    let mut version = false;
    for header in headers {
        let name = header.name;
        let value = header.value;
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(|&byte| byte == b',') {
                let token = token.trim_ascii();
                if token.is_empty() || token.eq_ignore_ascii_case(b"close") {
                    return false;
                }
                connection |= token.eq_ignore_ascii_case(b"upgrade");
            }
        } else if name.eq_ignore_ascii_case("upgrade") {
            if upgrade || !value.eq_ignore_ascii_case(b"websocket") {
                return false;
            }
            upgrade = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            let mut nonce = [0; 16];
            if key || value.len() != 24 || STANDARD.decode_slice(value, &mut nonce).ok() != Some(16)
            {
                return false;
            }
            key = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            if version || value != b"13" {
                return false;
            }
            version = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length") && value != b"0")
        {
            return false;
        }
    }
    connection && upgrade && key && version
}

/// 仅允许分块编码出现一次且位于最后。
fn chunked(value: &[u8]) -> bool {
    let mut seen = false;
    for coding in value.split(|&byte| byte == b',') {
        let coding = coding.trim_ascii();
        if seen || coding.is_empty() {
            return false;
        }
        seen = coding.eq_ignore_ascii_case(b"chunked");
    }
    seen
}

/// 按 RFC 9112 的四种请求目标形式检查方法与目标的组合。
fn valid_target(method: &str, path: &str) -> bool {
    if method == "CONNECT" {
        return valid_authority(path.as_bytes(), true);
    }
    if path == "*" {
        return method == "OPTIONS";
    }
    !path.contains('#')
        && path.parse::<hyper::Uri>().is_ok_and(|uri| {
            path.starts_with('/') || (uri.scheme().is_some() && uri.authority().is_some())
        })
}

/// 主机字段不得含用户信息，CONNECT 目标还须明确指定端口。
fn valid_authority(value: &[u8], require_port: bool) -> bool {
    let Ok(authority) = Authority::try_from(value) else {
        return false;
    };
    !authority.host().is_empty()
        && !value.contains(&b'@')
        && ((!require_port && authority.host().len() == value.len())
            || authority.port_u16().is_some())
}
