//! 设备只上报资源数值与计量口径，不附带主机名、设备标识、本地路径或时间戳。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

/// 客户端识别到的部署方式，无法可靠判定时保留未知。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Deployment {
    Native,
    Container,
    Unknown,
}

/// CPU 与内存独立标注统计口径，无可用容器配额时可以采用主机口径。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Host,
    Cgroup,
    Unknown,
}

/// 一次采样的资源快照，缺失值保留为空，不能当作零使用率。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub deployment: Deployment,
    pub cpu_scope: Scope,
    pub memory_scope: Scope,
    pub cpu_percent: Option<f32>,
    /// 容器配额允许不足一核。
    pub cpu_cores: Option<f32>,
    pub memory_used_bytes: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    /// 磁盘指标只统计客户端当前工作目录所在的文件系统。
    pub disk_used_bytes: Option<u64>,
    pub disk_total_bytes: Option<u64>,
}

impl Report {
    /// 校验可用值的边界，允许部分指标因平台限制独立缺失。
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.cpu_percent
                .is_none_or(|value| (0.0..=100.0).contains(&value)),
            "CPU 使用率必须为 0 至 100 的有限数"
        );
        ensure!(
            self.cpu_cores
                .is_none_or(|value| value > 0.0 && value <= 65_536.0),
            "CPU 核数须大于零且不超过 65536"
        );
        ensure!(
            valid_capacity(self.memory_used_bytes, self.memory_total_bytes),
            "内存容量无效"
        );
        ensure!(
            valid_capacity(self.disk_used_bytes, self.disk_total_bytes),
            "磁盘容量无效"
        );
        Ok(())
    }
}

/// 已用量和总量必须成对出现，总量为零时无法计算使用率。
fn valid_capacity(used: Option<u64>, total: Option<u64>) -> bool {
    match (used, total) {
        (None, None) => true,
        (Some(used), Some(total)) => total > 0 && used <= total,
        _ => false,
    }
}
