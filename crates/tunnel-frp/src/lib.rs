#![forbid(unsafe_code)]

//! FRP v0.72.0 兼容消息、握手和控制流加密

mod aead;
mod codec;
mod control;
mod framing;
mod hello;
mod legacy;
mod messages;
mod nat;
mod stream;
pub mod udp;

use md5::{Digest, Md5};
use std::{fmt, io};
use subtle::ConstantTimeEq;

pub use codec::FrpCodec;
pub use control::{ControlConnection, ControlReader, ControlRole, ControlWriter};
pub use hello::{
    BootstrapInfo, ClientCapabilities, ClientHello, CryptoCapabilities, CryptoSelection,
    MessageCapabilities, MessageSelection, ServerHello, ServerSelection,
};
pub use legacy::{LegacyCfbStream, legacy_cfb};
pub use messages::*;
pub use nat::*;

/// FRP 明文消息帧版本
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WireProtocol {
    #[default]
    V1,
    V2,
}

/// FRP 协商、帧解码以及流读写错误
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("FRP connection closed")]
    Closed,
    #[error("FRP I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("FRP JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unknown FRP v1 message type {0:?}")]
    UnknownV1Type(u8),
    #[error("unknown FRP v2 message type {0}")]
    UnknownV2Type(u16),
    #[error("FRP frame payload is too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("FRP frame has unsupported flags {0}")]
    UnsupportedFlags(u16),
    #[error("FRP v2 magic is invalid")]
    InvalidMagic,
    #[error("FRP message type mismatch")]
    MessageTypeMismatch,
    #[error("FRP wire protocol mismatch: expected {expected}, got {actual}")]
    ProtocolMismatch {
        expected: WireProtocol,
        actual: WireProtocol,
    },
    #[error("FRP v2 hello rejected: {0}")]
    Hello(String),
    #[error("FRP v2 control requires a completed hello exchange")]
    MissingCryptoNegotiation,
    #[error("FRP cryptographic operation failed")]
    Crypto,
}

/// 生成上游 FRP token 认证字段
pub fn auth_key(token: &str, timestamp: i64) -> String {
    let mut digest = Md5::new();
    digest.update(token.as_bytes());
    digest.update(timestamp.to_string().as_bytes());
    data_encoding::HEXLOWER.encode(&digest.finalize())
}

/// 以恒定时间比较指定时间的 FRP 认证字段
pub fn verify_auth_key(token: &str, timestamp: i64, supplied: &str) -> bool {
    auth_key(token, timestamp)
        .as_bytes()
        .ct_eq(supplied.as_bytes())
        .into()
}

impl fmt::Display for WireProtocol {
    /// 输出 FRP 配置使用的协议名
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn v1_round_trip_uses_frp_json_frame() {
        let (a, b) = duplex(4096);
        let mut writer = FrpCodec::new(a, WireProtocol::V1);
        let mut reader = FrpCodec::new(b, WireProtocol::V1);
        let message = Message::Login(Login {
            version: "0.72.0".into(),
            ..Default::default()
        });
        writer.write_message(&message).await.expect("write");
        assert_eq!(reader.read_message().await.expect("read"), message);
    }

    #[tokio::test]
    async fn v2_round_trip_includes_magic_and_type() {
        let (a, b) = duplex(4096);
        let mut writer = FrpCodec::new(a, WireProtocol::V2);
        let mut reader = FrpCodec::new(b, WireProtocol::V2);
        let message = Message::Ping(Ping::default());
        writer.write_v2_magic().await.expect("magic");
        writer.write_message(&message).await.expect("write");
        assert_eq!(reader.read_message().await.expect("read"), message);
    }

    #[test]
    fn token_auth_matches_frp() {
        assert!(verify_auth_key("token", 1, &auth_key("token", 1)));
        assert!(!verify_auth_key("token", 1, "bad"));
    }
}
