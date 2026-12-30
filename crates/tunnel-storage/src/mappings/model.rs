//! 穿透映射的期望配置、业务默认值及变更比较。
//!
//! 创建时间：2026-12-30T12:05:14+08:00
//! 版本：0.0.9
//! 作者：xigexb

use serde::{Deserialize, Serialize};
use tunnel_protocol as protocol;

/// 原生 TCP 未指定首包超时时使用的秒数。
pub const DEFAULT_FIRST_DATA_TIMEOUT_SECS: u16 = 10;

/// 接口、版本快照与数据库扩展配置共用首包超时默认值。
pub(super) fn default_first_data_timeout_secs() -> u16 {
    DEFAULT_FIRST_DATA_TIMEOUT_SECS
}

/// 缺省启用全局及客户端安全组。
fn default_true() -> bool {
    true
}

/// 归属账号下的映射期望配置，`port` 为空时由访问端提供监听入口
/// 已应用版本仅用于运行状态，配置比较和序列化均忽略它
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub path: String,
    pub label: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_true")]
    pub apply_global_security_group: bool,
    #[serde(default = "default_true")]
    pub apply_client_security_group: bool,
    pub kind: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// 按入口传输协议匹配的首包白名单，空列表表示不限制业务协议。
    #[serde(default)]
    pub business_protocols: Vec<String>,
    /// 原生 TCP 从接入至收到访问方首字节或完成协议识别的总时限，单位为秒。
    #[serde(default = "default_first_data_timeout_secs")]
    pub first_data_timeout_secs: u16,
    /// 允许先连接目标接收问候语，访问方仍须在时限内发出首字节。
    #[serde(default)]
    pub server_speaks_first: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_policy: Option<UdpPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_protocol: Option<protocol::target::TargetProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_idle_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_adapter: Option<protocol::target::TargetAdapter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<protocol::proxy_protocol::Version>,
    #[serde(default)]
    pub relay_protocol: Option<protocol::relay_protocol::RelayProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_compression: Option<bool>,
    #[serde(skip)]
    pub applied_revision: Option<i64>,
    pub target: String,
    pub enabled: bool,
}

impl Mapping {
    /// 带独立端口的 TCP/UDP 映射可按实际目标的传输协议执行健康检查。
    pub fn supports_native_health(&self) -> bool {
        self.port.is_some() && matches!(self.kind.as_str(), "tcp" | "udp")
    }

    /// 入口和目标协议可能不同，探测链路需要跳过业务转换后直接连接目标。
    pub fn native_target_is_udp(&self) -> bool {
        self.target_protocol.map_or_else(
            || self.kind == "udp",
            |protocol| protocol == protocol::target::TargetProtocol::Udp,
        )
    }

    /// 组装协议层目标配置，目标适配设置由返回值持有
    pub fn target_settings(&self) -> protocol::target::TargetSettings {
        protocol::target::TargetSettings {
            target_protocol: self.target_protocol,
            target_idle_ms: self.target_idle_ms,
            target_adapter: self.target_adapter.clone(),
        }
    }
}

impl PartialEq for Mapping {
    /// 判断两个配置是否相同，忽略仅在运行时生效的代次。
    fn eq(&self, other: &Self) -> bool {
        // 仅忽略运行代次。完整解构让新增配置字段在编译时就必须明确比较策略。
        let Self {
            path,
            label,
            note,
            apply_global_security_group,
            apply_client_security_group,
            kind,
            provider,
            port,
            business_protocols,
            first_data_timeout_secs,
            server_speaks_first,
            udp_policy,
            target_protocol,
            target_idle_ms,
            target_adapter,
            proxy_protocol,
            relay_protocol,
            relay_compression,
            applied_revision: _,
            target,
            enabled,
        } = other;
        self.path == *path
            && self.label == *label
            && self.note == *note
            && self.apply_global_security_group == *apply_global_security_group
            && self.apply_client_security_group == *apply_client_security_group
            && self.kind == *kind
            && self.provider == *provider
            && self.port == *port
            && self.business_protocols == *business_protocols
            && self.first_data_timeout_secs == *first_data_timeout_secs
            && self.server_speaks_first == *server_speaks_first
            && self.udp_policy == *udp_policy
            && self.target_protocol == *target_protocol
            && self.target_idle_ms == *target_idle_ms
            && self.target_adapter == *target_adapter
            && self.proxy_protocol == *proxy_protocol
            && self.relay_protocol == *relay_protocol
            && self.relay_compression == *relay_compression
            && self.target == *target
            && self.enabled == *enabled
    }
}

impl Eq for Mapping {}

/// 原生 UDP 映射的响应约束，最多 1024 个响应，超时单位为毫秒
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UdpPolicy {
    pub responses: u16,
    pub timeout_ms: u32,
}
