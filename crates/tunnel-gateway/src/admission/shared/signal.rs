//! 归并 SIP 与 RTSP 的请求行、序列号及消息首部边界识别。
//!
//! 创建时间：2026-12-30T13:02:31+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, complete};

/// 常用 SIP 客户端请求方法，使用固定集合避免任意文本触发长时间等待。
const SIP: &[&str] = &[
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "OPTIONS",
    "REGISTER",
    "INFO",
    "MESSAGE",
    "NOTIFY",
    "PRACK",
    "PUBLISH",
    "REFER",
    "SUBSCRIBE",
    "UPDATE",
];
/// RTSP 1.0 和 2.0 中的客户端请求方法。
const RTSP: &[&str] = &[
    "OPTIONS",
    "DESCRIBE",
    "ANNOUNCE",
    "SETUP",
    "PLAY",
    "PAUSE",
    "TEARDOWN",
    "GET_PARAMETER",
    "SET_PARAMETER",
    "REDIRECT",
    "RECORD",
    "PLAY_NOTIFY",
];

/// 增量查找完整首部，粘连的二进制正文不参与首部校验。
pub(super) fn stream(name: &str, data: &[u8], previous: usize) -> Decision {
    if !candidate(name, data) {
        return Decision::Reject;
    }
    for index in previous..data.len() {
        let byte = data[index];
        if (byte == b'\n') != (index > 0 && data[index - 1] == b'\r') {
            return Decision::Reject;
        }
        if byte == b'\n' && data[..=index].ends_with(b"\r\n\r\n") {
            return complete(request(name, &data[..index - 3], None).is_some());
        }
        if byte.is_ascii_control() && !matches!(byte, b'\t' | b'\r' | b'\n') {
            return Decision::Reject;
        }
    }
    Decision::NeedMore
}

/// SIP 数据报中声明的正文长度须与实际剩余长度一致。
pub(super) fn datagram(data: &[u8]) -> bool {
    if !candidate("sip", data) {
        return false;
    }
    let Some(end) = data.windows(4).position(|part| part == b"\r\n\r\n") else {
        return false;
    };
    request("sip", &data[..end], Some(data.len() - end - 4)).is_some()
}

/// 已知方法和分隔符最多比较固定长度的前缀。
fn candidate(name: &str, data: &[u8]) -> bool {
    let methods = if name == "sip" { SIP } else { RTSP };
    methods.iter().any(|method| {
        let token = method.as_bytes();
        token.starts_with(data)
            || data
                .strip_prefix(token)
                .is_some_and(|rest| rest.starts_with(b" "))
    })
}

/// 识别请求行与必要字段，拒绝未定界的 TCP SIP 消息和重复长度声明。
fn request(name: &str, head: &[u8], body: Option<usize>) -> Option<()> {
    let sip = name == "sip";
    let mut rows = std::str::from_utf8(head).ok()?.split("\r\n");
    let mut first = rows.next()?.split(' ');
    let method = first.next()?;
    let uri = first.next()?;
    let version = first.next()?;
    if first.next().is_some() || !target(sip, method, uri, version) {
        return None;
    }
    let mut via = false;
    let mut from = false;
    let mut to = false;
    let mut call = false;
    let mut cseq = false;
    let mut length = None;
    for (index, row) in rows.enumerate() {
        if index >= 128 || row.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return None;
        }
        let (key, value) = row.split_once(':')?;
        let key = key.trim_end();
        let value = value.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        let is = |long: &str, short: &str| {
            key.eq_ignore_ascii_case(long) || (sip && key.eq_ignore_ascii_case(short))
        };
        if key.eq_ignore_ascii_case("CSeq") {
            let mut parts = value.split_ascii_whitespace();
            let number = parts.next()?;
            if cseq
                || !number.bytes().all(|b| b.is_ascii_digit())
                || number.parse::<u32>().is_err()
                || (sip && parts.next()? != method)
                || parts.next().is_some()
            {
                return None;
            }
            cseq = true;
        } else if is("Content-Length", "l") {
            if length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            length = Some(value.parse::<usize>().ok()?);
        } else if sip && is("Via", "v") {
            let mut parts = value.split_ascii_whitespace();
            let transport = parts.next()?.strip_prefix("SIP/2.0/")?;
            if transport.is_empty() || parts.next().is_none() {
                return None;
            }
            via = true;
        } else if sip && is("From", "f") {
            from = !value.is_empty();
        } else if sip && is("To", "t") {
            to = !value.is_empty();
        } else if sip && is("Call-ID", "i") {
            call = !value.is_empty();
        }
    }
    if !cseq || sip && !(via && from && to && call) {
        return None;
    }
    match (body, length) {
        (Some(actual), Some(declared)) if actual != declared => None,
        (None, None) if sip => None,
        _ => Some(()),
    }
}

/// 请求的目标协议和版本须同时匹配，避免将同名 HTTP 方法误判为 RTSP。
fn target(sip: bool, method: &str, uri: &str, version: &str) -> bool {
    if uri.bytes().any(|b| !b.is_ascii_graphic()) {
        return false;
    }
    if sip {
        version == "SIP/2.0"
            && ["sip:", "sips:", "tel:"].iter().any(|&scheme| {
                uri.get(..scheme.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
                    && uri.len() > scheme.len()
            })
    } else {
        matches!(version, "RTSP/1.0" | "RTSP/2.0")
            && ((method == "OPTIONS" && uri == "*")
                || uri.parse::<hyper::Uri>().is_ok_and(|target| {
                    matches!(target.scheme_str(), Some("rtsp" | "rtsps" | "rtspu"))
                        && target.authority().is_some()
                }))
    }
}
