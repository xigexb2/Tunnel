//! Endpoint 公网入口配置。配置只在认证控制连接中短期下发，不写入 Endpoint 业务配置文件。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub const MAX_ROUTES: usize = 64;
pub const MAX_TEXT_BYTES: usize = 4096;
pub const MAX_CERTIFICATE_BYTES: usize = 256 * 1024;
pub const MAX_WAF_POLICY_BYTES: usize = 128 * 1024;
pub const MAX_SECURITY_RULES: usize = 128;
pub const CONFIG_SCHEMA: &str = "endpoint-ingress/v1";
pub const MAX_LEASE_SECONDS: u64 = 60;
const CONFIG_FRAME_HEADROOM: usize = 64;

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
    /// 同一 Endpoint 的单调配置序号，零表示旧协议帧。
    #[serde(default)]
    pub sequence: u64,
    /// 服务端生成快照的 Unix 秒时间。
    #[serde(default)]
    pub issued_at: i64,
    /// 快照租约的绝对到期时间，Endpoint 以此撤销监听。
    #[serde(default)]
    pub expires_at: i64,
    /// 对除 digest 外的完整快照计算的 SHA-256 摘要。
    #[serde(default)]
    pub digest: String,
}

impl Config {
    /// 生成可幂等校验的快照摘要，摘要计算不包含自身字段。
    pub fn compute_digest(&self) -> Result<String> {
        let mut canonical = self.clone();
        canonical.digest.clear();
        let bytes = serde_json::to_vec(&canonical)?;
        let digest = Sha256::digest(bytes);
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// 补齐当前快照的序号、租约绝对时间和摘要。
    pub fn seal(&mut self, sequence: u64, now: i64) -> Result<()> {
        ensure!(sequence > 0, "Endpoint 入口配置序号无效");
        ensure!(self.lease_seconds > 0, "Endpoint 入口租约无效");
        self.sequence = sequence;
        self.issued_at = now;
        self.expires_at = now.saturating_add(i64::from(self.lease_seconds));
        self.digest = self.compute_digest()?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(!self.grant.is_nil(), "Endpoint 入口授权编号无效");
        ensure!(
            !self.revision.is_empty() && self.revision.len() <= MAX_TEXT_BYTES,
            "Endpoint 入口修订无效"
        );
        ensure!(
            (1..=MAX_LEASE_SECONDS).contains(&u64::from(self.lease_seconds)),
            "Endpoint 入口租约无效"
        );
        if self.sequence != 0
            || self.issued_at != 0
            || self.expires_at != 0
            || !self.digest.is_empty()
        {
            ensure!(self.sequence > 0, "Endpoint 入口配置序号无效");
            ensure!(self.issued_at > 0, "Endpoint 入口配置签发时间无效");
            ensure!(
                self.expires_at > self.issued_at,
                "Endpoint 入口配置到期时间无效"
            );
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .min(i64::MAX as u64) as i64;
            ensure!(self.expires_at >= now - 30, "Endpoint 入口配置已过期");
            ensure!(
                self.expires_at <= now + MAX_LEASE_SECONDS as i64 + 30,
                "Endpoint 入口配置租约过长"
            );
            ensure!(
                self.digest.len() == 64 && self.digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "Endpoint 入口配置摘要无效"
            );
            ensure!(
                self.digest == self.compute_digest()?,
                "Endpoint 入口配置摘要校验失败"
            );
        }
        ensure!(self.routes.len() <= MAX_ROUTES, "Endpoint 入口数量超限");
        let encoded = crate::binary::encode(self)?;
        ensure!(
            encoded.len() <= crate::MAX_FRAME.saturating_sub(CONFIG_FRAME_HEADROOM),
            "Endpoint 入口配置超过单帧大小限制"
        );
        // Endpoint 上一个地址只能由一个底层传输监听器占用。HTTP、WS、TLS
        // 等 TCP 类入口不能仅按业务枚举值去重，否则服务端会下发互相
        // 冲突的快照，Endpoint 只能在应用阶段返回 Occupied。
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
                listeners.insert((route.listen, listener_transport(route.kind))),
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
                for rule in &security.security_rules {
                    if let Some(start) = rule.port_start {
                        ensure!(start != 0, "Endpoint 安全组起始端口无效");
                        ensure!(
                            rule.port_end.unwrap_or(start) >= start,
                            "Endpoint 安全组端口范围无效"
                        );
                    } else {
                        ensure!(
                            rule.port_end.is_none(),
                            "Endpoint 安全组结束端口缺少起始端口"
                        );
                    }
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

fn listener_transport(kind: Kind) -> &'static str {
    match kind {
        Kind::Tcp | Kind::Tls | Kind::Http | Kind::Https | Kind::Ws | Kind::Wss => "tcp",
        Kind::Udp | Kind::TlsUdp | Kind::Http3 | Kind::Quic => "udp",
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
    /// 与配置快照绑定的单调序号，防止旧回执覆盖新状态。
    #[serde(default)]
    pub sequence: u64,
    /// 回执所确认的快照摘要。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub digest: String,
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
        if self.sequence != 0 || !self.digest.is_empty() {
            ensure!(self.sequence > 0, "Endpoint 入口回执序号无效");
            ensure!(
                self.digest.len() == 64 && self.digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "Endpoint 入口回执摘要无效"
            );
        }
        if let Some(reason) = &self.reason {
            ensure!(reason.len() <= MAX_TEXT_BYTES, "Endpoint 入口回执原因过长");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            grant: Uuid::new_v4(),
            revision: "revision-1".into(),
            lease_seconds: 60,
            routes: Vec::new(),
            sequence: 0,
            issued_at: 0,
            expires_at: 0,
            digest: String::new(),
        }
    }

    #[test]
    fn sealed_config_validates_digest_and_lease() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut config = config();
        config.seal(1, now).expect("封存入口配置");
        config.validate().expect("校验入口配置");
    }

    #[test]
    fn tampered_config_digest_is_rejected() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut config = config();
        config.seal(1, now).expect("封存入口配置");
        config.revision = "tampered".into();
        assert!(config.validate().is_err());
    }
}
