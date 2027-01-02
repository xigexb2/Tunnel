//! 端口池占用查询与按授权筛选可选端口。

use super::{PortAvailability, PortPoolEntry};
use crate::Database;
use anyhow::{Result, ensure};
use std::collections::HashSet;

impl Database {
    /// 列出已登记的端口及所属授权组
    pub async fn port_pool_entries(&self) -> Result<Vec<PortPoolEntry>> {
        let (ports, allocated) = tokio::try_join!(self.list_port_pool(), self.port_occupation())?;
        Ok(ports
            .into_iter()
            .map(|entry| {
                let mut row = entry.view;
                let occupation = allocated.get(&row.port).copied().unwrap_or_default();
                row.tcp_allocated = occupation.0;
                row.udp_allocated = occupation.1;
                row
            })
            .collect())
    }

    /// 返回已配置的原生映射端口，供管理端排除停用映射遗留的重复候选。
    pub async fn native_mapping_ports(&self, kind: &str) -> Result<HashSet<u16>> {
        ensure!(matches!(kind, "tcp" | "udp"), "端口协议无效");
        Ok(self
            .read_native_mapping_ports(kind)
            .await?
            .into_iter()
            .collect())
    }

    /// 根据账号和指定提供端返回可分配的端口集合
    pub async fn available_ports(
        &self,
        owner: &str,
        provider: &str,
        kind: &str,
        endpoint_id: Option<&str>,
    ) -> Result<Vec<PortAvailability>> {
        ensure!(matches!(kind, "tcp" | "udp"), "端口协议无效");
        let (ports, allocated) = tokio::try_join!(self.list_port_pool(), self.port_occupation())?;
        Ok(ports
            .into_iter()
            .filter(|entry| {
                let used = allocated.get(&entry.view.port).copied().unwrap_or_default();
                (match endpoint_id {
                    Some(selected) => entry
                        .view
                        .endpoint_ids
                        .iter()
                        .any(|endpoint| endpoint == selected),
                    None => entry.view.endpoint_ids.is_empty(),
                }) && entry.allows(owner, provider)
                    && !(if kind == "tcp" { used.0 } else { used.1 })
            })
            .map(|entry| PortAvailability {
                port: entry.view.port,
                group_name: entry.view.group_name,
                endpoint_id: entry.view.endpoint_id,
            })
            .collect())
    }
}
