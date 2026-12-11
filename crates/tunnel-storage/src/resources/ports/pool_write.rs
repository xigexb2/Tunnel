//! 端口池批量写入与输入校验。

use crate::{Database, repository::port_pool::PoolChange};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

const MAX_BATCH: usize = 2048;

impl Database {
    /// 批量登记指定授权组的端口资源，冲突由事务和唯一约束处理
    pub async fn add_port_pool(&self, group_id: &str, ports: &[u16]) -> Result<()> {
        self.change_port_pool(
            batch_ports(ports, usize::from(u16::MAX))?,
            PoolChange::Add(group_id),
        )
        .await
    }

    /// 批量修改指定端口的授权组或启停状态
    pub async fn update_port_pool(
        &self,
        ports: &[u16],
        group_id: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<()> {
        ensure!(group_id.is_some() || enabled.is_some(), "缺少端口池变更");
        self.change_port_pool(
            batch_ports(ports, MAX_BATCH)?,
            PoolChange::Update {
                group: group_id,
                enabled,
            },
        )
        .await
    }

    /// 批量移除端口资源
    pub async fn delete_port_pool(&self, ports: &[u16]) -> Result<()> {
        self.change_port_pool(batch_ports(ports, MAX_BATCH)?, PoolChange::Delete)
            .await
    }
}

fn batch_ports(ports: &[u16], limit: usize) -> Result<BTreeSet<u16>> {
    ensure!(
        !ports.is_empty() && ports.len() <= limit && !ports.contains(&0),
        "每次须提交 1 到 {limit} 个有效端口"
    );
    let sorted: BTreeSet<_> = ports.iter().copied().collect();
    ensure!(sorted.len() == ports.len(), "端口批次包含重复值");
    Ok(sorted)
}
