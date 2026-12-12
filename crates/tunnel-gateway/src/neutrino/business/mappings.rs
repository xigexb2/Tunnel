//! 加载中微子提供端及其受管端口映射。
//!
//! 创建时间：2026-12-11T20:59:58+0800
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv6Addr,
};

/// 允许配置的映射总数，与网关监听容量一致。
const MAX_MAPPINGS: usize = 512;

/// 按已登记的 Tunnel 提供端组织的服务端配置。
#[derive(Default)]
pub struct NeutrinoMappings(HashMap<String, Vec<Mapping>>);

/// 访问端口使用的协议，与中微子连接入口无关。
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

/// 单条监听与客户端目标配置。
#[derive(Clone, Deserialize, PartialEq, Eq, Hash, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    #[serde(default)]
    pub provider_id: String,
    pub protocol: Protocol,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default = "default_udp_responses")]
    pub udp_responses: i32,
    #[serde(default = "default_udp_timeout_ms")]
    pub udp_timeout_ms: i64,
}

/// 默认每个 UDP 数据报等待一个响应。
fn default_udp_responses() -> i32 {
    1
}

/// 默认 UDP 响应时限为 5000 毫秒。
fn default_udp_timeout_ms() -> i64 {
    5000
}

impl TryFrom<&[Mapping]> for NeutrinoMappings {
    type Error = anyhow::Error;

    /// 校验映射列表，并按设备归类保存。
    ///
    /// # Errors
    ///
    /// 超过数量上限、字段无效或协议与端口组合重复时返回错误。
    fn try_from(mappings: &[Mapping]) -> Result<Self> {
        ensure!(mappings.len() <= MAX_MAPPINGS, "中微子映射超过数量上限");
        let mut result = Self::default();
        let mut endpoints = HashSet::new();
        for (index, mapping) in mappings.iter().enumerate() {
            mapping
                .validate()
                .with_context(|| format!("中微子映射第 {} 项配置无效", index + 1))?;
            ensure!(
                endpoints.insert((mapping.protocol, mapping.listen_port)),
                "中微子映射监听端口重复：{:?} {}",
                mapping.protocol,
                mapping.listen_port
            );
            result
                .0
                .entry(mapping.provider_id.clone())
                .or_default()
                .push(mapping.clone());
        }
        Ok(result)
    }
}

impl NeutrinoMappings {
    /// 返回该提供端配置的所有映射。
    pub(super) fn for_provider(&self, provider: &str) -> &[Mapping] {
        self.0.get(provider).map_or(&[], Vec::as_slice)
    }
}

impl Mapping {
    /// 校验上游能够表示的目标及本机接入的资源限制。
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.provider_id.is_empty() && self.provider_id.trim() == self.provider_id,
            "提供端标识无效"
        );
        ensure!(
            self.listen_port != 0 && self.target_port != 0,
            "端口不能为 0"
        );
        let host = &self.target_host;
        // 上游 TCP CONNECT 以冒号分割主机和端口，UDP 以 JSON 独立承载两个字段。
        let standard_host = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'));
        ensure!(
            standard_host || (self.protocol == Protocol::Udp && host.parse::<Ipv6Addr>().is_ok()),
            "目标主机地址无法通过指定协议发送"
        );
        ensure!(
            self.udp_responses <= 64 && self.udp_timeout_ms <= 60_000,
            "UDP 响应数最多 64 个，响应时限最长 60000 毫秒"
        );
        Ok(())
    }
}
