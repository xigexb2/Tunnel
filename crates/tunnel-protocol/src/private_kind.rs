//! 私有业务类型与密钥格式。

use super::Kind;
use serde::{Deserialize, Serialize};

/// 私有业务种类与中继数据帧的承载类型彼此独立。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PrivateKind {
    Stcp,
    Sudp,
    Xtcp,
}

impl PrivateKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stcp => "stcp",
            Self::Sudp => "sudp",
            Self::Xtcp => "xtcp",
        }
    }

    /// 仅识别协议规定的小写模式名称，未知名称返回 `None`
    pub const fn from_name(name: &str) -> Option<Self> {
        match name.as_bytes() {
            b"stcp" => Some(Self::Stcp),
            b"sudp" => Some(Self::Sudp),
            b"xtcp" => Some(Self::Xtcp),
            _ => None,
        }
    }

    /// 返回访问端对业务提供的承载类型，XTCP 对业务提供 TCP 字节流
    pub const fn transport(self) -> Kind {
        match self {
            Self::Stcp | Self::Xtcp => Kind::Tcp,
            Self::Sudp => Kind::Udp,
        }
    }
}

/// 检查 32 字节访问密钥对应的 Base64URL 长度与字符集，身份认证由调用方完成
pub fn valid_private_secret(secret: &str) -> bool {
    secret.len() == 43
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
