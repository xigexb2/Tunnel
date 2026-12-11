//! FRP v2 明文能力协商与握手摘要

use aws_lc_rs::{digest, rand};
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::Error;

/// v2 首个请求帧编号
pub(crate) const CLIENT_HELLO: u16 = 1;
/// v2 协商响应帧编号
pub(crate) const SERVER_HELLO: u16 = 2;
/// v2 二进制 UDP 消息编码名
pub(crate) const BINARY_UDP: &str = "binary-v1";
/// 上游 v2 握手要求每方提供的随机字节数
const RANDOM_LEN: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientHello {
    #[serde(default)]
    pub bootstrap: BootstrapInfo,
    #[serde(default)]
    pub capabilities: ClientCapabilities,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_mux: bool,
}

/// 判断上游 omitempty 是否应省略布尔字段
fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientCapabilities {
    #[serde(default)]
    pub message: MessageCapabilities,
    #[serde(default)]
    pub crypto: CryptoCapabilities,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageCapabilities {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codecs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp_packet_codecs: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CryptoCapabilities {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<String>,
    #[serde(default, with = "base64_bytes", skip_serializing_if = "Vec::is_empty")]
    pub client_random: Vec<u8>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerHello {
    #[serde(default)]
    pub selected: ServerSelection,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerSelection {
    #[serde(default)]
    pub message: MessageSelection,
    #[serde(default)]
    pub crypto: CryptoSelection,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageSelection {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub codec: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub udp_packet_codec: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CryptoSelection {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub algorithm: String,
    #[serde(default, with = "base64_bytes", skip_serializing_if = "Vec::is_empty")]
    pub server_random: Vec<u8>,
}

/// 支持的 v2 AEAD 算法
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Algorithm {
    Aes256Gcm,
    XChaCha20Poly1305,
}

impl Algorithm {
    /// 保存在线路和 HKDF 中使用的标准名称
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
        }
    }

    /// 解析 FRP v2 算法名
    fn parse(name: &str) -> Option<Self> {
        match name {
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            "xchacha20-poly1305" => Some(Self::XChaCha20Poly1305),
            _ => None,
        }
    }
}

/// 已完成的 v2 协商，仅包含公开的协商参数
#[derive(Debug)]
pub(crate) struct Negotiation {
    pub(crate) algorithm: Algorithm,
    pub(crate) transcript: digest::Digest,
    pub(crate) binary_udp: bool,
}

impl Negotiation {
    /// 摘要包含真实收发的 JSON 字节和各端标签、长度
    pub(crate) fn new(
        algorithm: Algorithm,
        binary_udp: bool,
        client_payload: &[u8],
        server_payload: &[u8],
    ) -> Self {
        let mut context = digest::Context::new(&digest::SHA256);
        context.update(b"frp wire v2 crypto transcript");
        for (label, payload) in [
            (b"client hello".as_slice(), client_payload),
            (b"server hello".as_slice(), server_payload),
        ] {
            context.update(&[0]);
            context.update(label);
            context.update(&[0]);
            context.update(&(payload.len() as u64).to_be_bytes());
            context.update(payload);
        }
        Self {
            algorithm,
            transcript: context.finish(),
            binary_udp,
        }
    }
}

impl ClientHello {
    /// 生成客户端随机数并声明支持的编码和算法
    pub(crate) fn generate(bootstrap: BootstrapInfo, binary_udp: bool) -> Result<Self, Error> {
        let mut algorithms = [Algorithm::Aes256Gcm, Algorithm::XChaCha20Poly1305];
        if !has_fast_aes() {
            algorithms.reverse();
        }
        Ok(Self {
            bootstrap,
            capabilities: ClientCapabilities {
                message: MessageCapabilities {
                    codecs: vec!["json".into()],
                    udp_packet_codecs: if binary_udp {
                        vec![BINARY_UDP.into()]
                    } else {
                        Vec::new()
                    },
                },
                crypto: CryptoCapabilities {
                    algorithms: algorithms.map(|value| value.name().into()).into(),
                    client_random: random_bytes()?,
                },
            },
        })
    }

    /// 按客户端声明顺序选择首个支持的算法
    pub(crate) fn select(&self, binary_udp: bool) -> Result<(ServerHello, Algorithm), Error> {
        if !contains(&self.capabilities.message.codecs, "json") {
            return Err(Error::Hello("unsupported message codec".into()));
        }
        validate_random("client", &self.capabilities.crypto.client_random)?;
        let algorithm = self
            .capabilities
            .crypto
            .algorithms
            .iter()
            .find_map(|name| Algorithm::parse(name))
            .ok_or_else(|| Error::Hello("no supported crypto algorithm".into()))?;
        let binary_udp =
            binary_udp && contains(&self.capabilities.message.udp_packet_codecs, BINARY_UDP);
        Ok((
            ServerHello {
                selected: ServerSelection {
                    message: MessageSelection {
                        codec: "json".into(),
                        udp_packet_codec: if binary_udp {
                            BINARY_UDP.into()
                        } else {
                            String::new()
                        },
                    },
                    crypto: CryptoSelection {
                        algorithm: algorithm.name().into(),
                        server_random: random_bytes()?,
                    },
                },
                error: String::new(),
            },
            algorithm,
        ))
    }

    /// 验证服务端选择了客户端声明过的编码和加密能力
    pub(crate) fn verify(&self, hello: &ServerHello) -> Result<Algorithm, Error> {
        if !hello.error.is_empty() {
            return Err(Error::Hello(hello.error.clone()));
        }
        if hello.selected.message.codec != "json" {
            return Err(Error::Hello("unsupported selected message codec".into()));
        }
        let udp = &hello.selected.message.udp_packet_codec;
        if !udp.is_empty()
            && (udp != BINARY_UDP || !contains(&self.capabilities.message.udp_packet_codecs, udp))
        {
            return Err(Error::Hello("unsupported selected UDP packet codec".into()));
        }
        let crypto = &hello.selected.crypto;
        validate_random("server", &crypto.server_random)?;
        Algorithm::parse(&crypto.algorithm)
            .filter(|_| contains(&self.capabilities.crypto.algorithms, &crypto.algorithm))
            .ok_or_else(|| Error::Hello("unsupported selected crypto algorithm".into()))
    }
}

/// 分析能力列表是否包含指定标识
fn contains(options: &[String], value: &str) -> bool {
    options.iter().any(|option| option == value)
}

/// 检查握手方提供的随机数长度
fn validate_random(role: &str, value: &[u8]) -> Result<(), Error> {
    if value.len() != RANDOM_LEN {
        return Err(Error::Hello(format!(
            "invalid crypto {role} random length {}, want {RANDOM_LEN}",
            value.len()
        )));
    }
    Ok(())
}

/// 从系统随机源获取握手随机数
fn random_bytes() -> Result<Vec<u8>, Error> {
    let mut value = vec![0; RANDOM_LEN];
    rand::fill(&mut value).map_err(|_| Error::Crypto)?;
    Ok(value)
}

/// 根据上游客户端的硬件能力优先选择 AES-GCM
fn has_fast_aes() -> bool {
    #[cfg(target_arch = "x86_64")]
    return std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("pclmulqdq")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("ssse3");
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(target_arch = "powerpc64")]
    return true;
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "powerpc64"
    )))]
    return false;
}

mod base64_bytes {
    use super::{Deserialize, STANDARD};
    use base64::Engine;
    use serde::{Deserializer, Serializer};

    /// 以 Go encoding/json 的 base64 字符串表示握手字节
    pub(super) fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(value))
    }

    /// 解码 base64 字符串，null 作为缺省字节处理
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        let string = Option::<String>::deserialize(de)?.unwrap_or_default();
        STANDARD.decode(string).map_err(serde::de::Error::custom)
    }
}
