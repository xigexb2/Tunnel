//! Endpoint 公网入口配置。配置只在认证控制连接中短期下发，不写入 Endpoint 业务配置文件。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::SocketAddr};
use uuid::Uuid;

pub const MAX_ROUTES: usize = 64;
pub const MAX_TEXT_BYTES: usize = 4096;
pub const MAX_CERTIFICATE_BYTES: usize = 256 * 1024;
pub const MAX_WAF_POLICY_BYTES: usize = 128 * 1024;
pub const MAX_SECURITY_RULES: usize = 128;

/// Endpoint 本地入口协议。暂未实现的协议必须在 ACK 中明确拒绝。
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Tcp,
    Udp,
    Tls,
    TlsUdp,
    Http,
    Https,
    Http3,
    Ws,
    Wss,
    Quic,
}

/// 经过服务端策略编译后下发的安全组规则快照。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRule {
    pub action: SecurityAction,
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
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
    pub waf_policy: Option<String>,
    #[serde(default)]
    pub security_rules: Vec<SecurityRule>,
}

/// 一条 Endpoint 公网入口租约。目标客户端由服务端签发授权路径标识。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub id: Uuid,
    pub path: String,
    pub listen: SocketAddr,
    pub host: String,
    pub kind: Kind,
    pub target_client: String,
    pub target_path: String,
    pub route_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<RouteSecurity>,
}

/// Server 下发的 Endpoint 入口快照，过期后 Endpoint 必须撤销全部监听。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub grant: Uuid,
    pub revision: String,
    pub lease_seconds: u8,
    pub routes: Vec<Route>,
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.grant.is_nil(), "Endpoint 入口授权编号无效");
        ensure!(
            !self.revision.is_empty() && self.revision.len() <= MAX_TEXT_BYTES,
            "Endpoint 入口修订无效"
        );
        ensure!(
            (1..=60).contains(&self.lease_seconds),
            "Endpoint 入口租约无效"
        );
        ensure!(self.routes.len() <= MAX_ROUTES, "Endpoint 入口数量超限");
        let mut listeners = HashSet::with_capacity(self.routes.len());
        for route in &self.routes {
            ensure!(!route.id.is_nil(), "Endpoint 入口编号无效");
            ensure!(
                !route.path.is_empty() && route.path.len() <= MAX_TEXT_BYTES,
                "Endpoint 入口路径无效"
            );
            ensure!(
                route.listen.port() != 0
                    && !route.listen.ip().is_multicast()
                    && !matches!(route.listen.ip(), std::net::IpAddr::V4(ip) if ip.is_broadcast()),
                "Endpoint 入口监听地址无效"
            );
            crate::validate_path(&route.path)?;
            crate::validate_path(&route.target_path)?;
            ensure!(
                listeners.insert((route.listen, route.kind)),
                "Endpoint 入口监听重复"
            );
            ensure!(
                !route.host.is_empty()
                    && route.host.len() <= MAX_TEXT_BYTES
                    && !route.host.contains(['/', '?', '#', '@'])
                    && !route.host.chars().any(char::is_control),
                "Endpoint 入口主机无效"
            );
            ensure!(
                !route.target_client.is_empty() && route.target_client.len() <= MAX_TEXT_BYTES,
                "Endpoint 入口目标客户端无效"
            );
            ensure!(
                !route.target_path.is_empty() && route.target_path.len() <= MAX_TEXT_BYTES,
                "Endpoint 入口目标路径无效"
            );
            ensure!(
                !route.route_revision.is_empty() && route.route_revision.len() <= MAX_TEXT_BYTES,
                "Endpoint 入口路由修订无效"
            );
            if let Some(security) = &route.security {
                ensure!(
                    security.security_rules.len() <= MAX_SECURITY_RULES,
                    "Endpoint 安全组规则数量超限"
                );
                if let Some(value) = &security.certificate_pem {
                    ensure!(
                        value.len() <= MAX_CERTIFICATE_BYTES,
                        "Endpoint 证书材料过大"
                    );
                }
                if let Some(value) = &security.private_key_pem {
                    ensure!(
                        value.len() <= MAX_CERTIFICATE_BYTES,
                        "Endpoint 私钥材料过大"
                    );
                }
                if let Some(value) = &security.waf_policy {
                    ensure!(value.len() <= MAX_WAF_POLICY_BYTES, "Endpoint WAF 策略过大");
                }
            }
            if matches!(
                route.kind,
                Kind::Tls | Kind::TlsUdp | Kind::Https | Kind::Wss | Kind::Http3
            ) {
                let security = route
                    .security
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("TLS、HTTPS 和 WSS 入口必须提供证书材料"))?;
                ensure!(
                    security.certificate_pem.is_some() && security.private_key_pem.is_some(),
                    "TLS、HTTPS 和 WSS 入口必须同时提供证书和私钥"
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppliedStatus {
    Applied,
    Rejected,
    Unsupported,
    Occupied,
}

/// Endpoint 对入口快照的原子应用回执。拒绝时必须带原因代码，禁止静默忽略。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Applied {
    pub grant: Uuid,
    pub revision: String,
    pub status: AppliedStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Applied {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.grant.is_nil(), "Endpoint 入口回执授权编号无效");
        ensure!(
            !self.revision.is_empty() && self.revision.len() <= MAX_TEXT_BYTES,
            "Endpoint 入口回执修订无效"
        );
        if let Some(reason) = &self.reason {
            ensure!(reason.len() <= MAX_TEXT_BYTES, "Endpoint 入口回执原因过长");
        }
        Ok(())
    }
}
