//! 在当前认证控制连接中分段传递证书与安全策略，仅完整校验后才交给监听器。

use super::Config;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub const PART_BYTES: usize = 48 * 1024;
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub sequence: u64,
    pub total: usize,
    pub offset: usize,
    #[serde(with = "crate::binary::byte_vec")]
    pub data: Vec<u8>,
}

impl Config {
    /// 常规快照仍使用单帧。超出控制帧预算时，按相同摘要覆盖的完整结构分段。
    pub fn transfer(&self) -> Result<Option<Vec<u8>>> {
        let encoded = serde_json::to_vec(self)?;
        ensure!(encoded.len() <= MAX_BYTES, "Endpoint 入口快照超过传输上限");
        Ok((encoded.len() > PART_BYTES).then_some(encoded))
    }
}

#[derive(Default)]
pub struct Assembly {
    pending: Option<Pending>,
}

struct Pending {
    sequence: u64,
    total: usize,
    data: Vec<u8>,
    started: Instant,
}

impl Assembly {
    /// 每条控制连接最多暂存一个快照，拒绝乱序、重复、跨快照拼接及超时分片。
    pub fn push(&mut self, part: Part) -> Result<Option<Config>> {
        ensure!(
            part.sequence > 0
                && part.total <= MAX_BYTES
                && part.total > PART_BYTES
                && part.offset < part.total
                && part.data.len() == (part.total - part.offset).min(PART_BYTES),
            "Endpoint 入口分片大小无效"
        );
        let mut pending = self.pending.take().unwrap_or_else(|| Pending {
            sequence: part.sequence,
            total: part.total,
            data: Vec::new(),
            started: Instant::now(),
        });
        ensure!(
            pending.started.elapsed() < Duration::from_secs(10)
                && part.sequence == pending.sequence
                && part.total == pending.total
                && part.offset == pending.data.len(),
            "Endpoint 入口分片顺序或租约无效"
        );
        pending.data.extend_from_slice(&part.data);
        if pending.data.len() != pending.total {
            self.pending = Some(pending);
            return Ok(None);
        }
        let config: Config = serde_json::from_slice(&pending.data)?;
        ensure!(
            config.sequence == pending.sequence,
            "Endpoint 入口快照序号不匹配"
        );
        Ok(Some(config))
    }

    pub fn in_progress(&self) -> bool {
        self.pending.is_some()
    }
}
