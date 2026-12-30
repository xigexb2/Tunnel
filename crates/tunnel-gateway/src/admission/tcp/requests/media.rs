//! 先验证 HTTP/1 头的完整性，再根据方法、目标及协议专有字段判断应用类型。
//!
//! 创建时间：2026-12-30T13:08:02+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, complete, http, shared};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use httparse::{Header, Request, Status};

/// 在方法前缀互斥时直接排除，不因首行、首部跨越多个分片而重复解析。
pub(super) fn classify(name: &str, data: &[u8], previous: usize) -> Decision {
    let methods: &[&[u8]] = match name {
        "webdav" => &[
            b"PROPFIND ",
            b"PROPPATCH ",
            b"MKCOL ",
            b"COPY ",
            b"MOVE ",
            b"LOCK ",
            b"UNLOCK ",
        ],
        "http_connect" => &[b"CONNECT "],
        "doh" => &[b"GET ", b"POST "],
        "upnp" => &[b"POST ", b"SUBSCRIBE ", b"UNSUBSCRIBE ", b"NOTIFY "],
        _ => &[b"POST "],
    };
    if !methods
        .iter()
        .any(|m| data.starts_with(m) || m.starts_with(data))
    {
        return Decision::Reject;
    }
    match http::classify(data, previous, false) {
        // 只在通用检查确定首部结束后提取字段，不解析正文或下一条请求。
        Decision::Accept => complete(matches_application(name, data)),
        other => other,
    }
}

/// 复用网关的首部数量上限，按应用约定组合判定，不能仅凭请求路径放行。
fn matches_application(name: &str, data: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut request = Request::new(&mut headers);
    if !matches!(request.parse(data), Ok(Status::Complete(_))) {
        return false;
    }
    let (Some(method), Some(path)) = (request.method, request.path) else {
        return false;
    };
    let headers = &*request.headers;
    let content = field(headers, "content-type")
        .and_then(|value| value.split(|&b| b == b';').next())
        .unwrap_or_default()
        .trim_ascii();
    let action = field(headers, "soapaction");
    match name {
        "webdav" => match method {
            "COPY" | "MOVE" => field(headers, "destination").is_some(),
            "UNLOCK" => field(headers, "lock-token").is_some(),
            "PROPFIND" | "PROPPATCH" | "MKCOL" | "LOCK" => true,
            _ => false,
        },
        // 通用解析器已验证 CONNECT 的主机和端口，隧道模式禁止携带请求体。
        "http_connect" => {
            method == "CONNECT"
                && field(headers, "transfer-encoding").is_none()
                && field(headers, "content-length").is_none_or(|v| v == b"0")
        }
        "ipp" => method == "POST" && content.eq_ignore_ascii_case(b"application/ipp"),
        "doh" => match method {
            "GET" => dns_parameter(path),
            "POST" => content.eq_ignore_ascii_case(b"application/dns-message"),
            _ => false,
        },
        "grpc_web" => method == "POST" && grpc_web(path, content),
        "soap" => {
            method == "POST"
                && (content.eq_ignore_ascii_case(b"application/soap+xml")
                    || (content.eq_ignore_ascii_case(b"text/xml") && action.is_some()))
        }
        "upnp" if method == "POST" => {
            content.eq_ignore_ascii_case(b"text/xml") && action.is_some_and(upnp_action)
        }
        "upnp" => event(method, headers),
        _ => false,
    }
}

/// 只返回单次声明的非空字段，避免从冲突的应用标识中挑选匹配项。
fn field<'a>(headers: &[Header<'a>], name: &str) -> Option<&'a [u8]> {
    let mut values = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    let value = values.next()?.value;
    (values.next().is_none() && !value.is_empty()).then_some(value)
}

/// RFC 8484 的 GET 参数是未补位的 Base64URL，解码后必须为完整 DNS 查询。
fn dns_parameter(path: &str) -> bool {
    let Some((_, query)) = path.split_once('?') else {
        return false;
    };
    let mut parameters = query.split('&').filter_map(|p| p.strip_prefix("dns="));
    let Some(encoded) = parameters.next() else {
        return false;
    };
    parameters.next().is_none()
        && URL_SAFE_NO_PAD
            .decode(encoded)
            .is_ok_and(|message| shared::udp("dns", &message))
}

/// gRPC-Web 的服务和方法分别占一个路径段，二进制和文本编码均可用。
fn grpc_web(path: &str, content: &[u8]) -> bool {
    let Ok(uri) = path.parse::<hyper::Uri>() else {
        return false;
    };
    let mut parts = uri.path().split('/');
    if !matches!((parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(""), Some(service), Some(method), None) if !service.is_empty() && !method.is_empty())
    {
        return false;
    }
    [
        "application/grpc-web",
        "application/grpc-web+proto",
        "application/grpc-web+json",
        "application/grpc-web-text",
        "application/grpc-web-text+proto",
        "application/grpc-web-text+json",
    ]
    .iter()
    .any(|media| content.eq_ignore_ascii_case(media.as_bytes()))
}

/// UPnP 控制命令采用服务类型和动作名称组成的 SOAPAction。
fn upnp_action(action: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(action) else {
        return false;
    };
    let Some((service, command)) = value.trim_matches('"').split_once('#') else {
        return false;
    };
    service.starts_with("urn:") && service.contains(":service:") && !command.is_empty()
}

/// 区分 UPnP 订阅、续订、退订及事件通知，拒绝只有方法名的请求。
fn event(method: &str, headers: &[Header<'_>]) -> bool {
    let sid = field(headers, "sid").is_some_and(|v| v.starts_with(b"uuid:") && v.len() > 5);
    let event = field(headers, "nt") == Some(b"upnp:event");
    let callback =
        field(headers, "callback").is_some_and(|v| v.starts_with(b"<http://") && v.ends_with(b">"));
    match method {
        "SUBSCRIBE" => (event && callback && !sid) || (sid && !event && !callback),
        "UNSUBSCRIBE" => sid && !event && !callback,
        "NOTIFY" => {
            sid && event
                && field(headers, "nts") == Some(b"upnp:propchange")
                && field(headers, "seq").is_some_and(|v| v.iter().all(u8::is_ascii_digit))
        }
        _ => false,
    }
}
