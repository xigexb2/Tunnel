//! FRP v0.72.0 XTCP 会合控制消息

use serde::{Deserialize, Serialize};

/// 访问端检查代理权限或向控制端发起会合
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatHoleVisitor {
    #[serde(default)]
    pub transaction_id: String,
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub pre_check: bool,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub sign_key: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub mapped_addrs: Vec<String>,
    #[serde(default)]
    pub assisted_addrs: Vec<String>,
}

/// 代理端响应服务端指定的会合标识
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatHoleClient {
    #[serde(default)]
    pub transaction_id: String,
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub sid: String,
    #[serde(default)]
    pub mapped_addrs: Vec<String>,
    #[serde(default)]
    pub assisted_addrs: Vec<String>,
}

/// 会合响应中建议探测的闭区间端口
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortsRange {
    #[serde(default)]
    pub from: u16,
    #[serde(default)]
    pub to: u16,
}

/// 控制端发送给一方的探测策略
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatHoleDetectBehavior {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub mode: u8,
    #[serde(default)]
    pub ttl: u8,
    #[serde(default)]
    pub send_delay_ms: u32,
    #[serde(default, rename = "read_timeout")]
    pub read_timeout_ms: u32,
    #[serde(default)]
    pub candidate_ports: Vec<PortsRange>,
    #[serde(default)]
    pub send_random_ports: u16,
    #[serde(default)]
    pub listen_random_ports: u16,
}

/// 关联到发起方事务的会合结果
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatHoleResp {
    #[serde(default)]
    pub transaction_id: String,
    #[serde(default)]
    pub sid: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub candidate_addrs: Vec<String>,
    #[serde(default)]
    pub assisted_addrs: Vec<String>,
    #[serde(default)]
    pub detect_behavior: NatHoleDetectBehavior,
    #[serde(default)]
    pub error: String,
}

/// 服务端在已分配的 XTCP 工作流上发出的会合标识
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatHoleSid {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transaction_id: String,
    #[serde(default)]
    pub sid: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub response: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
}

/// 判断是否省略上游定义的响应字段
fn is_false(value: &bool) -> bool {
    !*value
}

/// 代理端报告探测是否建立直连
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatHoleReport {
    #[serde(default)]
    pub sid: String,
    #[serde(default)]
    pub success: bool,
}
