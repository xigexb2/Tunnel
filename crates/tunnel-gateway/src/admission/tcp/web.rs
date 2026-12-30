//! 将 Web 协议和可通过 TLS 协商标识区分的协议分派到对应的首包解析器。
//!
//! 创建时间：2026-12-30T12:59:46+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, http, tls};

/// 只读取入口尚未转发的字节，前缀互斥时立即排除该协议。
pub(super) fn classify(name: &str, data: &[u8], previous: usize) -> Decision {
    match name {
        "http" if data.first().is_none_or(u8::is_ascii_graphic) => {
            http::classify(data, previous, false)
        }
        "http2" => http::http2(data),
        "websocket" if b"GET ".starts_with(data) || data.starts_with(b"GET ") => {
            http::classify(data, previous, true)
        }
        "tls" | "https" | "mqtts" | "dot" => tls::classify(name, data),
        _ => Decision::Reject,
    }
}
