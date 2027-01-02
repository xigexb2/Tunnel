//! Endpoint 入口安全组和 HTTP 安全策略快照。

use serde::{Deserialize, Serialize};

/// 模式、资源预算和 SecLang 必须取自同一份策略，避免检测规则被误用为强制拦截。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IngressWafPolicy {
    pub seclang: String,
    pub detect_only: bool,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub request_timeout_ms: u64,
}

/// 经过服务端策略编译后下发的安全组规则快照。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRule {
    /// 同一安全组按编译顺序连续下发，组内首条命中，组间必须全部通过。
    pub group: u16,
    pub default_action: SecurityAction,
    pub action: SecurityAction,
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_start: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_end: Option<u16>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityAction {
    Allow,
    Deny,
}

/// Endpoint 入口所需的最小 TLS/WAF 材料。私钥只允许出现在认证控制帧中。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSecurity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf_policy: Option<IngressWafPolicy>,
    #[serde(default)]
    pub security_rules: Vec<SecurityRule>,
}
