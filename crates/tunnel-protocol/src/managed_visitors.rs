//! 访问入口通过已认证的设备控制连接下发。

use serde::{Deserialize, Serialize};
use std::{fmt, net::SocketAddr};
use uuid::Uuid;

/// 控制会话未续期时，访问入口配置的默认存续时间，单位为秒
pub const LEASE_SECONDS: u8 = 12;
pub const MAX_ROUTES: usize = 128;
pub const XTCP_RETRY_HEADER: &str = "x-xigexb-xtcp-retry";
pub const LISTENER_RESERVE_HEADER: &str = "x-xigexb-visitor-listener-reserve";

/// 管理端可指定本机单播地址或通配地址，由客户端内核确认可绑定。
pub fn valid_listener(listen: SocketAddr) -> bool {
    listen.port() != 0
        && !listen.ip().is_multicast()
        && !matches!(listen.ip(), std::net::IpAddr::V4(ip) if ip.is_broadcast())
}

/// 由访问端事先尝试绑定的本地监听，结果使用相同预留编号回传
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerReservation {
    pub id: Uuid,
    pub path: String,
    pub listen: SocketAddr,
    pub kind: crate::Kind,
}

/// 区分成功预留、地址已占用和其他无法绑定的结果
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerStatus {
    Reserved,
    Occupied,
    Unavailable,
}

/// 按访问监听限制协商时间和故障恢复探测频率。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XtcpRetryPolicy {
    pub direct_timeout_ms: u16,
    pub min_retry_interval_seconds: u16,
    pub max_retries_per_hour: u8,
}

impl Default for XtcpRetryPolicy {
    fn default() -> Self {
        Self {
            direct_timeout_ms: 3000,
            min_retry_interval_seconds: 15,
            max_retries_per_hour: 8,
        }
    }
}

impl XtcpRetryPolicy {
    /// 校验直连等待时间、秒级重试间隔和每小时重试次数的范围
    pub fn valid(self) -> bool {
        (100..=crate::p2p::NEGOTIATION_BUDGET.as_millis() as u16).contains(&self.direct_timeout_ms)
            && (1..=3600).contains(&self.min_retry_interval_seconds)
            && (1..=60).contains(&self.max_retries_per_hour)
    }
}

/// 托管访问入口的业务模式，用于选择本地监听和远端访问路径
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Tcp,
    Udp,
    Stcp,
    Sudp,
    Xtcp,
}

impl Kind {
    /// 解析固定的小写业务模式名称，未定义名称返回 `None`
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "stcp" => Some(Self::Stcp),
            "sudp" => Some(Self::Sudp),
            "xtcp" => Some(Self::Xtcp),
            _ => None,
        }
    }

    /// 访问者模式与实际需要绑定的本地套接字协议分别建模。
    pub const fn transport(self) -> crate::Kind {
        match self {
            Self::Tcp | Self::Stcp | Self::Xtcp => crate::Kind::Tcp,
            Self::Udp | Self::Sudp => crate::Kind::Udp,
        }
    }
}

/// 一条网关映射路径及其访问端本地监听和策略
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub path: String,
    pub listen: SocketAddr,
    pub kind: Kind,
    pub gateway_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_source: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xtcp_retry: Option<XtcpRetryPolicy>,
}

impl Route {
    /// 调整重试策略只影响之后接入的连接。
    pub fn same_entry(&self, other: &Self) -> bool {
        self.path == other.path
            && self.listen == other.listen
            && self.kind == other.kind
            && self.gateway_endpoint == other.gateway_endpoint
            && self.forward_source == other.forward_source
    }
}

/// 与短期访问授权及修订绑定的访问入口配置
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub grant: Uuid,
    pub revision: String,
    pub lease_seconds: u8,
    pub routes: Vec<Route>,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("revision", &self.revision)
            .field("lease_seconds", &self.lease_seconds)
            .field("route_count", &self.routes.len())
            .finish_non_exhaustive()
    }
}
