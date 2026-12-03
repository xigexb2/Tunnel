//! 读取已认证连接的二进制协议代次。

use std::fmt;
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderValue};
use tunnel_protocol::{PEER_GENERATION, PEER_GENERATION_HEADER, PEER_GENERATION_MIN};

#[derive(Debug)]
pub enum PeerGenerationError {
    Invalid,
    Unsupported(u8),
}

impl fmt::Display for PeerGenerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => f.write_str("设备兼容代次声明无效"),
            Self::Unsupported(generation) => write!(
                f,
                "对端兼容代次 {generation} 超出本机支持范围 {}",
                version_window()
            ),
        }
    }
}

impl std::error::Error for PeerGenerationError {}

/// 必须声明规范的二进制代次，重复和缺失的声明均拒绝。
pub fn peer_generation(headers: &HeaderMap) -> Result<u8, PeerGenerationError> {
    let all = headers.get_all(PEER_GENERATION_HEADER);
    let mut values = all.iter();
    let generation = match values.next() {
        None => return Err(PeerGenerationError::Invalid),
        Some(value) => {
            let raw = value.to_str().map_err(|_| PeerGenerationError::Invalid)?;
            if values.next().is_some()
                || !(1..=3).contains(&raw.len())
                || (raw.len() > 1 && raw.starts_with('0'))
                || !raw.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(PeerGenerationError::Invalid);
            }
            raw.parse().map_err(|_| PeerGenerationError::Invalid)?
        }
    };
    check_generation(generation)
}

pub fn check_generation(generation: u8) -> Result<u8, PeerGenerationError> {
    if !(PEER_GENERATION_MIN..=PEER_GENERATION).contains(&generation) {
        return Err(PeerGenerationError::Unsupported(generation));
    }
    Ok(generation)
}

pub fn generation_header() -> HeaderValue {
    HeaderValue::from(u16::from(PEER_GENERATION))
}

pub fn version_window() -> String {
    format!("{PEER_GENERATION_MIN}-{PEER_GENERATION}")
}
