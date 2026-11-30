//! 在独立表中保存映射限速和提供设备默认限速

use crate::{Backend, Database, row};
use anyhow::Result;
use sqlx::{Any, Row, Transaction};
use tunnel_protocol::bandwidth::{BandwidthLimits, DeviceBandwidthLimits};

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS mapping_bandwidth (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, policy TEXT NOT NULL,
    PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username)
);
CREATE TABLE IF NOT EXISTS device_bandwidth (
    device VARCHAR(36) PRIMARY KEY, policy TEXT NOT NULL,
    FOREIGN KEY(device) REFERENCES devices(id) ON DELETE CASCADE
);
"#;

impl Database {
    pub async fn owns_bandwidth_provider(&self, owner: &str, device: &str) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, String>(&self.sql(
            "SELECT d.id FROM devices d JOIN device_owners o ON o.device=d.id \
             WHERE d.id=? AND o.owner=? AND d.role='provider'",
        ))
        .bind(device)
        .bind(owner)
        .fetch_optional(self.read_pool())
        .await?
        .is_some())
    }

    pub async fn device_bandwidth(&self, device: &str) -> Result<DeviceBandwidthLimits> {
        let policy = sqlx::query(&self.sql("SELECT policy FROM device_bandwidth WHERE device=?"))
            .bind(device)
            .fetch_optional(self.read_pool())
            .await?;
        match policy {
            None => Ok(DeviceBandwidthLimits::default()),
            Some(row) => Ok(serde_json::from_str(&row::utf8(&row, "policy")?)?),
        }
    }

    pub async fn save_device_bandwidth(
        &self,
        device: &str,
        limits: DeviceBandwidthLimits,
    ) -> Result<()> {
        if limits == DeviceBandwidthLimits::default() {
            sqlx::query(&self.sql("DELETE FROM device_bandwidth WHERE device=?"))
                .bind(device)
                .execute(&mut *self.write_connection().await?)
                .await?;
            return Ok(());
        }
        let query = match self.backend {
            Backend::Mysql => {
                "INSERT INTO device_bandwidth(device,policy) VALUES(?,?) \
                 ON DUPLICATE KEY UPDATE policy=VALUES(policy)"
            }
            _ => {
                "INSERT INTO device_bandwidth(device,policy) VALUES(?,?) \
                 ON CONFLICT(device) DO UPDATE SET policy=excluded.policy"
            }
        };
        sqlx::query(&self.sql(query))
            .bind(device)
            .bind(serde_json::to_string(&limits)?)
            .execute(&mut *self.write_connection().await?)
            .await?;
        Ok(())
    }

    /// 逐批装载已配置的提供设备策略，监听开放前恢复
    pub async fn device_bandwidth_page(
        &self,
        after: &str,
    ) -> Result<Vec<(String, DeviceBandwidthLimits)>> {
        let rows = sqlx::query(&self.sql(
            "SELECT device,policy FROM device_bandwidth WHERE device>? ORDER BY device LIMIT 128",
        ))
        .bind(after)
        .fetch_all(self.read_pool())
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    row.try_get("device")?,
                    serde_json::from_str(&row::utf8(&row, "policy")?)?,
                ))
            })
            .collect()
    }

    pub async fn mapping_bandwidth(&self, owner: &str, path: &str) -> Result<BandwidthLimits> {
        let stored =
            sqlx::query(&self.sql("SELECT policy FROM mapping_bandwidth WHERE owner=? AND path=?"))
                .bind(owner)
                .bind(path)
                .fetch_optional(self.read_pool())
                .await?;
        match stored {
            None => Ok(BandwidthLimits::default()),
            Some(stored) => Ok(serde_json::from_str(&row::utf8(&stored, "policy")?)?),
        }
    }

    pub async fn save_mapping_bandwidth(
        &self,
        owner: &str,
        path: &str,
        limits: BandwidthLimits,
    ) -> Result<()> {
        if limits == BandwidthLimits::default() {
            sqlx::query(&self.sql("DELETE FROM mapping_bandwidth WHERE owner=? AND path=?"))
                .bind(owner)
                .bind(path)
                .execute(&mut *self.write_connection().await?)
                .await?;
            return Ok(());
        }
        let query = match self.backend {
            Backend::Mysql => {
                "INSERT INTO mapping_bandwidth(owner,path,policy) VALUES(?,?,?) \
                               ON DUPLICATE KEY UPDATE policy=VALUES(policy)"
            }
            _ => {
                "INSERT INTO mapping_bandwidth(owner,path,policy) VALUES(?,?,?) \
                  ON CONFLICT(owner,path) DO UPDATE SET policy=excluded.policy"
            }
        };
        sqlx::query(&self.sql(query))
            .bind(owner)
            .bind(path)
            .bind(serde_json::to_string(&limits)?)
            .execute(&mut *self.write_connection().await?)
            .await?;
        Ok(())
    }

    /// 分批恢复，避免启动时同时给全部持久行分配内存。
    pub async fn mapping_bandwidth_page(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Vec<(String, String, BandwidthLimits)>> {
        let rows = sqlx::query(&self.sql(
            "SELECT owner,path,policy FROM mapping_bandwidth WHERE owner>? OR (owner=? AND path>?) \
             ORDER BY owner,path LIMIT 128",
        ))
        .bind(owner)
        .bind(owner)
        .bind(path)
        .fetch_all(self.read_pool())
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    row.try_get("owner")?,
                    row.try_get("path")?,
                    serde_json::from_str(&row::utf8(&row, "policy")?)?,
                ))
            })
            .collect()
    }

    pub(crate) async fn remove_mapping_bandwidth(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        path: &str,
    ) -> Result<()> {
        sqlx::query(&self.sql("DELETE FROM mapping_bandwidth WHERE owner=? AND path=?"))
            .bind(owner)
            .bind(path)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
}
