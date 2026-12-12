//! 校验客户端导出请求，固定允许的传输和文件范围。
//!
//! author: xigexb
//! data: 2026-12-12T13:40:46+08:00
//! since: 0.0.2

use super::invalid;
use crate::ApiError;
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Artifact {
    Preview,
    Bundle,
    File,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Transport {
    #[default]
    Tcp,
    Kcp,
    Quic,
    Websocket,
    Wss,
}

impl Transport {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Kcp => "kcp",
            Self::Quic => "quic",
            Self::Websocket => "websocket",
            Self::Wss => "wss",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum ProxyKind {
    Tcp,
    Udp,
}

impl ProxyKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proxy {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyKind,
    pub local_host: String,
    pub local_port: u16,
    pub remote_port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Draft {
    pub artifact: Artifact,
    pub file: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub web_port: Option<u16>,
    pub tls: Option<bool>,
    pub jks_password: Option<Zeroizing<String>>,
    pub legacy_index: Option<usize>,
    pub revision: Option<u64>,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
}

impl Draft {
    pub fn needs(&self, file: &str) -> bool {
        self.artifact == Artifact::Bundle
            || (self.artifact == Artifact::File && self.file.as_deref() == Some(file))
    }

    pub fn validate(&self) -> Result<(), ApiError> {
        if self.port == Some(0)
            || self.web_port == Some(0)
            || self.host.as_deref().is_some_and(|host| !valid_host(host))
            || self.proxies.len() > 256
            || (self.artifact == Artifact::File) != self.file.is_some()
        {
            return Err(invalid("部署参数或文件选择无效"));
        }
        let mut names = std::collections::HashSet::new();
        for proxy in &self.proxies {
            if proxy.name.is_empty()
                || proxy.name.len() > 128
                || proxy.name.chars().any(char::is_control)
                || proxy.local_port == 0
                || !valid_host(&proxy.local_host)
                || !names.insert(&proxy.name)
            {
                return Err(invalid("FRP 代理名称、目标主机或端口无效"));
            }
        }
        Ok(())
    }
}

/// 导出的目标只接受独立 DNS 主机名或 IP，拒绝含凭据、路径及模板的地址。
fn valid_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !ip.is_unspecified();
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}
