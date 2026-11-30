//! 端口池批量写入与输入校验。

use crate::Database;
use anyhow::{Result, ensure};
use std::collections::{BTreeSet, HashSet};

const MAX_BATCH: usize = 2048;

impl Database {
    pub async fn add_port_pool(&self, group_id: &str, ports: &[u16]) -> Result<()> {
        let ports = batch_ports(ports)?;
        ensure!(self.port_group(group_id).await?.is_some(), "端口组不存在");
        let mut tx = self.begin_write().await?;
        for port in ports {
            sqlx::query(
                &self.sql("INSERT INTO ingress_port_pool(port,group_id,enabled) VALUES(?,?,1)"),
            )
            .bind(i64::from(port))
            .bind(group_id)
            .execute(&mut **tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn update_port_pool(
        &self,
        ports: &[u16],
        group_id: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<()> {
        let ports = batch_ports(ports)?;
        ensure!(group_id.is_some() || enabled.is_some(), "缺少端口池变更");
        if let Some(group_id) = group_id {
            ensure!(self.port_group(group_id).await?.is_some(), "端口组不存在");
        }
        let present: HashSet<u16> = self
            .list_port_pool()
            .await?
            .into_iter()
            .map(|entry| entry.view.port)
            .collect();
        ensure!(
            ports.iter().all(|port| present.contains(port)),
            "部分端口不在端口池"
        );
        let mut tx = self.begin_write().await?;
        for port in ports {
            if let Some(group_id) = group_id {
                sqlx::query(&self.sql("UPDATE ingress_port_pool SET group_id=? WHERE port=?"))
                    .bind(group_id)
                    .bind(i64::from(port))
                    .execute(&mut **tx)
                    .await?;
            }
            if let Some(enabled) = enabled {
                sqlx::query(&self.sql("UPDATE ingress_port_pool SET enabled=? WHERE port=?"))
                    .bind(i64::from(enabled))
                    .bind(i64::from(port))
                    .execute(&mut **tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_port_pool(&self, ports: &[u16]) -> Result<()> {
        let ports = batch_ports(ports)?;
        let occupation = self.port_occupation().await?;
        ensure!(
            ports.iter().all(|port| !occupation.contains_key(port)),
            "请先删除或移走占用端口的映射"
        );
        let mut tx = self.begin_write().await?;
        for port in ports {
            let result = sqlx::query(&self.sql("DELETE FROM ingress_port_pool WHERE port=?"))
                .bind(i64::from(port))
                .execute(&mut **tx)
                .await?;
            ensure!(result.rows_affected() == 1, "部分端口不在端口池");
        }
        tx.commit().await?;
        Ok(())
    }
}

fn batch_ports(ports: &[u16]) -> Result<BTreeSet<u16>> {
    ensure!(
        !ports.is_empty() && ports.len() <= MAX_BATCH && !ports.contains(&0),
        "每次须提交 1 到 2048 个有效端口"
    );
    let sorted: BTreeSet<_> = ports.iter().copied().collect();
    ensure!(sorted.len() == ports.len(), "端口批次包含重复值");
    Ok(sorted)
}
