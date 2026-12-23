//! 网关下发给客户端的 DDNS 公网地址探测任务。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{fmt, net::IpAddr};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

/// 通过已认证控制连接下发的客户端 DNS 执行材料。
///
/// 凭据只在控制连接内存中短暂存在。手动实现 Debug，避免诊断日志打印密文。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientProvider {
    pub kind: String,
    pub credentials: String,
    pub zone: String,
    pub record_name: String,
    pub ttl: u32,
    pub owner_marker: String,
    pub takeover: bool,
    #[serde(default)]
    pub record_id: Option<String>,
    #[serde(default)]
    pub last_written: Option<IpAddr>,
}

impl fmt::Debug for ClientProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientProvider")
            .field("kind", &self.kind)
            .field("credentials", &"<redacted>")
            .field("zone", &self.zone)
            .field("record_name", &self.record_name)
            .field("ttl", &self.ttl)
            .field("owner_marker", &self.owner_marker)
            .field("takeover", &self.takeover)
            .field("record_id", &self.record_id)
            .field("last_written", &self.last_written)
            .finish()
    }
}

impl ClientProvider {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.kind.is_empty() && self.kind.len() <= 32,
            "客户端 DNS 服务商无效"
        );
        ensure!(
            !self.credentials.is_empty()
                && self.credentials.len() <= 16 * 1024
                && !self.credentials.bytes().any(|byte| byte == 0),
            "客户端 DNS 凭据无效"
        );
        ensure!(
            !self.zone.is_empty() && self.zone.len() <= 253,
            "客户端 DNS 区域无效"
        );
        ensure!(
            !self.record_name.is_empty() && self.record_name.len() <= 253,
            "客户端 DNS 记录名无效"
        );
        ensure!((30..=86_400).contains(&self.ttl), "客户端 DNS TTL 无效");
        ensure!(
            !self.owner_marker.is_empty() && self.owner_marker.len() <= 128,
            "客户端 DNS 所有权标记无效"
        );
        if let Some(record_id) = &self.record_id {
            ensure!(
                !record_id.is_empty() && record_id.len() <= 128,
                "客户端 DNS 记录标识无效"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub task_id: Uuid,
    pub revision: i64,
    pub urls: Vec<String>,
    pub family: AddressFamily,
    pub interval_secs: u32,
    pub sequence: u64,
    #[serde(default)]
    pub client_provider: Option<ClientProvider>,
}

impl Assignment {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.task_id.is_nil(), "DDNS 任务标识无效");
        ensure!(self.revision > 0, "DDNS 配置版本无效");
        ensure!(
            !self.urls.is_empty() && self.urls.len() <= 8,
            "DDNS 探测源数量无效"
        );
        ensure!(
            (30..=86_400).contains(&self.interval_secs),
            "DDNS 探测周期无效"
        );
        ensure!(self.sequence > 0, "DDNS 探测序列无效");
        for url in &self.urls {
            ensure!(
                url.starts_with("https://") && url.len() <= 512,
                "DDNS 探测源必须使用 HTTPS"
            );
        }
        if let Some(provider) = &self.client_provider {
            provider.validate()?;
        }
        Ok(())
    }
}
