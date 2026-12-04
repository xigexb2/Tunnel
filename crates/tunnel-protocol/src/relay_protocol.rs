//! 工作中继协议及提供端声明的可用范围。

use serde::{Deserialize, Serialize};
use std::{fmt, net::SocketAddr, str::FromStr};
use uuid::Uuid;

/// KCP 工作中继的默认 UDP 端口。
pub const DEFAULT_KCP_RELAY_PORT: u16 = 9654;

pub const RELAY_PROTOCOLS_HEADER: &str = "x-xigexb-relay-protocols";
pub const COMPRESSION_POLICY_HEADER: &str = "x-xigexb-relay-compression-policy";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayProtocol {
    Tcp,
    Kcp,
    Quic,
    Websocket,
    Wss,
    Mqtt,
}

impl RelayProtocol {
    pub const ALL: [Self; 6] = [
        Self::Tcp,
        Self::Kcp,
        Self::Quic,
        Self::Websocket,
        Self::Wss,
        Self::Mqtt,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Kcp => "kcp",
            Self::Quic => "quic",
            Self::Websocket => "websocket",
            Self::Wss => "wss",
            Self::Mqtt => "mqtt",
        }
    }

    pub fn from_endpoint(endpoint: &str) -> Result<Self, InvalidRelayProtocols> {
        match endpoint.split_once("://").map(|(scheme, _)| scheme) {
            Some("tls") => Ok(Self::Tcp),
            Some("kcp") => Ok(Self::Kcp),
            Some("quic") => Ok(Self::Quic),
            Some("ws") => Ok(Self::Websocket),
            Some("wss") => Ok(Self::Wss),
            _ => Err(InvalidRelayProtocols),
        }
    }

    const fn mask(self) -> u8 {
        1 << (self as u8)
    }
}

impl FromStr for RelayProtocol {
    type Err = InvalidRelayProtocols;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.name() == value)
            .ok_or(InvalidRelayProtocols)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayProtocols {
    default: RelayProtocol,
    mask: u8,
}

impl RelayProtocols {
    pub fn new(default: RelayProtocol) -> Self {
        Self {
            default,
            mask: default.mask(),
        }
    }

    pub fn insert(&mut self, protocol: RelayProtocol) -> Result<(), InvalidRelayProtocols> {
        if self.contains(protocol) {
            return Err(InvalidRelayProtocols);
        }
        self.mask |= protocol.mask();
        Ok(())
    }

    pub fn default_protocol(self) -> RelayProtocol {
        self.default
    }

    pub fn contains(self, protocol: RelayProtocol) -> bool {
        self.mask & protocol.mask() != 0
    }

    pub fn iter(self) -> impl Iterator<Item = RelayProtocol> {
        std::iter::once(self.default).chain(
            RelayProtocol::ALL
                .into_iter()
                .filter(move |protocol| *protocol != self.default && self.contains(*protocol)),
        )
    }
}

impl FromStr for RelayProtocols {
    type Err = InvalidRelayProtocols;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut protocols = value.split(',');
        let mut supported = Self::new(protocols.next().ok_or(InvalidRelayProtocols)?.parse()?);
        for protocol in protocols {
            supported.insert(protocol.parse()?)?;
        }
        Ok(supported)
    }
}

impl fmt::Display for RelayProtocols {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.default.name())?;
        for protocol in self.iter().skip(1) {
            write!(output, ",{}", protocol.name())?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct InvalidRelayProtocols;

impl fmt::Display for InvalidRelayProtocols {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("工作中继协议无效或重复")
    }
}

impl std::error::Error for InvalidRelayProtocols {}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayWork {
    pub ticket: Uuid,
    pub target: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_settings: Option<super::target::TargetSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SocketAddr>,
    pub mode: RelayWorkMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayWorkMode {
    Tcp,
    Udp,
    Datagrams,
    ProxyTcp {
        #[serde(deserialize_with = "crate::proxy_protocol::deserialize_wire_version")]
        version: crate::proxy_protocol::Version,
        source: SocketAddr,
        destination: SocketAddr,
    },
    ProxyUdp {
        source: SocketAddr,
        destination: SocketAddr,
    },
}
