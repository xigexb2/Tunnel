//! 端口池占用查询与按授权筛选可选端口。

use super::{PoolEntry, PortAvailability, PortPoolEntry, read_port};
use crate::Database;
use anyhow::{Result, ensure};
use sqlx::Row;
use std::collections::HashMap;

const ALLOCATION_ROWS: usize = 2 * u16::MAX as usize;
const PORT_ENTRIES: &str = "SELECT p.port,p.group_id,p.enabled,g.name AS group_name,g.enabled AS group_enabled,g.scope,g.assignee     FROM ingress_port_pool p JOIN ingress_port_groups g ON p.group_id=g.id ORDER BY p.port";

impl Database {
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

    pub async fn available_ports(
        &self,
        owner: &str,
        provider: &str,
        kind: &str,
    ) -> Result<Vec<PortAvailability>> {
        ensure!(matches!(kind, "tcp" | "udp"), "端口协议无效");
        let (ports, allocated) = tokio::try_join!(self.list_port_pool(), self.port_occupation())?;
        Ok(ports
            .into_iter()
            .filter(|entry| {
                let used = allocated.get(&entry.view.port).copied().unwrap_or_default();
                entry.allows(owner, provider) && !(if kind == "tcp" { used.0 } else { used.1 })
            })
            .map(|entry| PortAvailability {
                port: entry.view.port,
                group_name: entry.view.group_name,
            })
            .collect())
    }

    pub(super) async fn list_port_pool(&self) -> Result<Vec<PoolEntry>> {
        Ok(sqlx::query_as(PORT_ENTRIES)
            .fetch_all(self.read_pool())
            .await?)
    }

    pub(super) async fn port_occupation(&self) -> Result<HashMap<u16, (bool, bool)>> {
        let mut ports = HashMap::<u16, (bool, bool)>::new();
        let rows = sqlx::query("SELECT port,kind FROM native_port_claims")
            .fetch_all(self.read_pool())
            .await?;
        ensure!(rows.len() <= ALLOCATION_ROWS, "端口占用记录超出范围");
        for row in rows {
            let flags = ports.entry(read_port(&row)?).or_default();
            match row.try_get::<String, _>("kind")?.as_str() {
                "tcp" => flags.0 = true,
                "udp" => flags.1 = true,
                _ => {}
            }
        }
        Ok(ports)
    }
}
