//! 识别 HTTP 上层应用、版本控制及网关协议的第一条客户端请求。
//!
//! 创建时间：2026-12-30T13:08:02+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod gateway;
mod lines;
mod media;

use super::{Decision, MAX_PREFIX, http, shared};

/// 输入为完整的累计前缀，previous 是本次读取前已检查的长度。
pub(super) fn classify(name: &str, data: &[u8], previous: usize) -> Decision {
    if previous > data.len() || data.len() > MAX_PREFIX {
        return Decision::Reject;
    }
    match name {
        "webdav" | "ipp" | "http_connect" | "doh" | "grpc_web" | "soap" | "upnp" => {
            media::classify(name, data, previous)
        }
        "git" => lines::git(data),
        "irc" | "rsync" => lines::classify(name, data, previous),
        "ajp" => gateway::ajp(data),
        "fastcgi" => gateway::fastcgi(data),
        _ => Decision::Reject,
    }
}

/// 报文边界已确定，字段缺失或内容无效均直接拒绝。
fn complete(valid: bool) -> Decision {
    if valid {
        Decision::Accept
    } else {
        Decision::Reject
    }
}
