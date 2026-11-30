#![forbid(unsafe_code)]

//! 第一阶段原生协议。控制消息使用 JSON，数据帧保留应用负载边界

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

pub mod bandwidth;
pub mod control_auth;
pub mod frame;
pub mod mapping_source;
pub mod p2p;
pub mod proxy_protocol;
pub mod relay_auth;
pub mod relay_protocol;
pub mod snapshot;

pub const ENROLL: &str = "/_xigexb/enroll";
pub const CONTROL: &str = "/_xigexb/control";
pub const RELAY: &str = "/_xigexb/relay";
pub const SUBPROTOCOL: &str = "xigexb-tunnel.v1";
/// 原生 v1 内的设备兼容代次。无声明的历史制品按代次 0 接入
pub const PEER_GENERATION_HEADER: &str = "x-xigexb-peer-generation";
pub const PEER_WINDOW_HEADER: &str = "x-xigexb-compatible-generations";
pub const PEER_GENERATION: u8 = 1;
pub const PEER_GENERATION_MIN: u8 = 0;
pub const UDP_SESSION_HEADER: &str = "x-xigexb-udp-session";
pub const ROTATION_HEADER: &str = "x-xigexb-device-rotation";
/// 访问令牌仅随设备的认证入口请求发送，区别于通信口令
pub const OIDC_ACCESS_HEADER: &str = "x-xigexb-oidc-access";
pub const MAX_FRAME: usize = 70 * 1024;
pub const IO_TIMEOUT_SECS: u64 = 10;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Tcp,
    Udp,
}

impl Kind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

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

    pub const fn from_name(name: &str) -> Option<Self> {
        match name.as_bytes() {
            b"stcp" => Some(Self::Stcp),
            b"sudp" => Some(Self::Sudp),
            b"xtcp" => Some(Self::Xtcp),
            _ => None,
        }
    }

    pub const fn transport(self) -> Kind {
        match self {
            Self::Stcp | Self::Xtcp => Kind::Tcp,
            Self::Sudp => Kind::Udp,
        }
    }
}

/// 访问密钥由服务端生成，固定为无填充的 32 字节 Base64URL 编码。
pub fn valid_private_secret(secret: &str) -> bool {
    secret.len() == 43
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    PublishMapping {
        publication: mapping_source::Publish,
    },
    ConfigSnapshot {
        message: snapshot::Ack,
    },
    Enroll {
        token: String,
        csr: String,
    },
    Renew {
        csr: String,
    },
    RenewIdentity {
        operation_id: Uuid,
        csr: String,
    },
    Control,
    Bind {
        ticket: Uuid,
    },
    Visit {
        kind: Kind,
    },
    VisitPrivate {
        kind: PrivateKind,
        secret: String,
    },
    P2pVisit {
        secret: String,
        trust: Vec<u8>,
    },
    P2pProvider {
        access_id: Uuid,
        trust: Vec<u8>,
    },
    P2pCandidates {
        report: p2p::CandidateReport,
    },
    P2pReady,
    P2pDirectSelected,
    P2pTraffic {
        bytes_up: u64,
        bytes_down: u64,
        final_sample: bool,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    MappingPublished {
        revision: i64,
    },
    MappingPublishRejected {
        reason: mapping_source::Rejection,
    },
    ConfigSnapshot {
        message: snapshot::Command,
    },
    Certificate {
        chain: String,
        expires_at: i64,
    },
    Ready,
    ReadyDatagrams,
    Heartbeat {
        rotate: bool,
    },
    RotateIdentity {
        operation_id: Uuid,
    },
    Open {
        ticket: Uuid,
        target: SocketAddr,
        kind: Kind,
    },
    OpenProxyTcp {
        ticket: Uuid,
        target: SocketAddr,
        version: proxy_protocol::Version,
        source: SocketAddr,
        destination: SocketAddr,
    },
    OpenDatagrams {
        ticket: Uuid,
        target: SocketAddr,
    },
    OpenRelay {
        protocol: relay_protocol::RelayProtocol,
        work: relay_protocol::RelayWork,
    },
    OpenP2p {
        access_id: Uuid,
        target: SocketAddr,
    },
    P2pProbe {
        endpoint: SocketAddr,
        ticket: Uuid,
    },
    P2pProbeCandidates {
        endpoint: SocketAddr,
        ticket: Uuid,
    },
    P2pPeer {
        access_id: Uuid,
        address: SocketAddr,
        trust: Vec<u8>,
    },
    P2pPeerCandidates {
        access_id: Uuid,
        address: SocketAddr,
        report: p2p::CandidateReport,
        trust: Vec<u8>,
    },
    P2pCommitted {
        expires_at: i64,
    },
    P2pSelectDirect {
        expires_at: i64,
    },
    P2pLease {
        expires_at: i64,
    },
    P2pTrafficRecorded,
    Error {
        message: String,
    },
}

/// 只接收无编码的规范路径，避免网关和代理对路径解释不一致
pub fn validate_path(path: &str) -> Result<()> {
    ensure!(
        path.len() <= 128 && path.starts_with('/'),
        "路径必须以斜线开始且不超过 128 字节"
    );
    ensure!(
        path[1..].split('/').all(|part| !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))),
        "路径只允许字母、数字、短横线和下划线"
    );
    ensure!(
        path != "/_xigexb" && !path.starts_with("/_xigexb/"),
        "保留路径不能分配给业务"
    );
    Ok(())
}

/// 目标由管理员选择，并由 provider 的本地精确许可列表再次限制
pub fn validate_target(target: SocketAddr) -> Result<()> {
    ensure!(
        target.port() != 0 && !target.ip().is_unspecified() && !target.ip().is_multicast(),
        "目标地址无效"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_is_canonical_and_reserved_namespace_is_closed() {
        assert!(validate_path("/team-one/dns_1").is_ok());
        for path in [
            "/",
            "/_xigexb",
            "/_xigexb/control",
            "/a//b",
            "/a/../b",
            "/a%2Fb",
            "/a?b",
            "/a/",
        ] {
            assert!(validate_path(path).is_err(), "{path}");
        }
    }

    #[test]
    fn public_request_cannot_override_target() {
        assert!(
            serde_json::from_str::<Request>(
                r#"{"op":"visit","kind":"tcp","target":"127.0.0.1:1"}"#
            )
            .is_err()
        );
        assert!(validate_target("0.0.0.0:53".parse().unwrap()).is_err());
        assert!(validate_target("127.0.0.1:53".parse().unwrap()).is_ok());
    }
}
