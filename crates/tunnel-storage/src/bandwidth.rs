//! 在独立表中保存映射的双向限速策略，未配置时使用无限速默认值。

use crate::{Backend, Database, row};
use anyhow::Result;
use sqlx::{Any, Row, Transaction};
use tunnel_protocol::bandwidth::BandwidthLimits;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS mapping_bandwidth (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, policy TEXT NOT NULL,
    PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username)
);
"#;

impl Database {
    pub async fn mapping_bandwidth(&self, owner: &str, path: &str) -> Result<BandwidthLimits> {
        let stored =
            sqlx::query(&self.sql("SELECT policy FROM mapping_bandwidth WHERE owner=? AND path=?"))
                .bind(owner)
                .bind(path)
                .fetch_optional(&self.pool)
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
                .execute(&self.pool)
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
            .execute(&self.pool)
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
        .fetch_all(&self.pool)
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
