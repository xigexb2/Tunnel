//! 已认证设备的有界公开元数据和功能开关

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROFILE_HEADER: &str = "x-xigexb-device-profile";
pub const PROFILE_MAX_BYTES: usize = 2048;
pub const PROFILE_MAX_ENCODED: usize = 2731;
/// 设备公开元数据中声明运行角色的固定键。
pub const ROLE_METADATA_KEY: &str = "xigexb.role";
/// Endpoint 只承载入口和访问端连接，不作为映射提供端。
pub const ENDPOINT_ROLE: &str = "endpoint";

/// 正式控制会话可按设备配置启停的协议能力
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureGate {
    ConfigSnapshot,
    P2p,
    ProxyProtocol,
    UdpSession,
}

/// 仅在正式设备控制会话声明同账号可读的公开字段
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceProfile {
    pub feature_gates: BTreeMap<FeatureGate, bool>,
    pub metadata: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
}

impl DeviceProfile {
    /// 读取已校验的 Endpoint 角色标记。
    pub fn is_endpoint(&self) -> bool {
        self.metadata
            .get(ROLE_METADATA_KEY)
            .is_some_and(|value| value == ENDPOINT_ROLE)
    }
    /// 校验每组条目数、键值字符范围及两组内容的合计字节数
    pub fn validate(&self) -> Result<()> {
        let mut total = 0;
        for entries in [&self.metadata, &self.annotations] {
            ensure!(entries.len() <= 16, "设备公开字段每组最多 16 项");
            for (name, value) in entries {
                ensure!(
                    (1..=64).contains(&name.len())
                        && name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                        }),
                    "设备公开字段名称无效"
                );
                ensure!(
                    value.len() <= 256 && value.chars().all(|ch| !ch.is_control()),
                    "设备公开字段内容无效"
                );
                total += name.len() + value.len();
            }
        }
        ensure!(total <= 1024, "设备公开字段超出总长度");
        Ok(())
    }

    /// 显式要求的能力必须能由本地配置开启
    pub fn apply(&self, gate: FeatureGate, available: bool) -> Result<bool> {
        let Some(desired) = self.feature_gates.get(&gate) else {
            return Ok(available);
        };
        ensure!(!desired || available, "本地未提供设备功能 {gate:?}");
        Ok(*desired)
    }
}
