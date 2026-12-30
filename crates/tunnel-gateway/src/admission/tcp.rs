//! 按首字节分派 TCP 明文协议，识别期间只借用入口已缓存的数据。
//!
//! 创建时间：2026-12-30T12:05:09+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod http;
mod mqtt;

use super::Decision;

/// TCP 入口允许暂存的最大首部或 CONNECT 报文长度，单位为字节。
pub(super) const MAX_PREFIX: usize = 64 * 1024;

/// 识别完整的首个协议前缀，调用方只追加数据并传入追加前的长度。
///
/// HTTP 方法与 MQTT CONNECT 的首字节互斥。后续粘连的数据不参与匹配，
/// 放行后由入口把整个缓冲区按原顺序发送，协议识别不替代应用层认证。
pub(super) fn classify(protocols: &[String], data: &[u8], previous_len: usize) -> Decision {
    if previous_len > data.len() || data.len() > MAX_PREFIX {
        return Decision::Reject;
    }
    let decision = match data.first() {
        None => Decision::NeedMore,
        Some(0x10) if protocols.iter().any(|p| p == "mqtt") => mqtt::classify(data),
        Some(byte) if byte.is_ascii_graphic() && protocols.iter().any(|p| p == "http") => {
            http::classify(data, previous_len)
        }
        _ => Decision::Reject,
    };
    match decision {
        // 达到上限仍不完整时禁止继续分配或截断放行。
        Decision::NeedMore if data.len() == MAX_PREFIX => Decision::Reject,
        _ => decision,
    }
}
