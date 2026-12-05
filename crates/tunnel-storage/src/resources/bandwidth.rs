//! 在独立表中保存映射限速和提供设备默认限速

use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::Result;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use tunnel_protocol::bandwidth::{BandwidthLimits, DeviceBandwidthLimits};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS mapping_bandwidth (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, policy TEXT NOT NULL,
    PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username)
);
CREATE TABLE IF NOT EXISTS device_bandwidth (
    device VARCHAR(36) PRIMARY KEY, policy TEXT NOT NULL,
    FOREIGN KEY(device) REFERENCES clients(id) ON DELETE CASCADE
);
"#;

struct StoredPolicy(String);
struct DevicePolicy(String, String);
struct MappingPolicy(String, String, String);

macro_rules! policy_rows {
    ($row:ty, $text:ident) => {
        impl FromRow<'_, $row> for StoredPolicy {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self(row.$text("policy")?))
            }
        }

        impl FromRow<'_, $row> for DevicePolicy {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self(row.$text("device")?, row.$text("policy")?))
            }
        }

        impl FromRow<'_, $row> for MappingPolicy {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self(
                    row.$text("owner")?,
                    row.$text("path")?,
                    row.$text("policy")?,
                ))
            }
        }
    };
}

policy_rows!(SqliteRow, try_get);
policy_rows!(PgRow, try_get);
policy_rows!(MySqlRow, try_get_unchecked);

impl Database {
    /// 复核设备属于当前账号，供编辑设备限速前校验
    pub async fn owns_bandwidth_provider(&self, owner: &str, device: &str) -> Result<bool> {
        self.owns_client(owner, device).await
    }

    /// 读取设备限速定义，未配置时返回默认限制
    pub async fn device_bandwidth(&self, device: &str) -> Result<DeviceBandwidthLimits> {
        let statement = self.sql("SELECT policy FROM device_bandwidth WHERE device=?");
        let policy = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(device)
                .fetch_optional(pool)
                .await?
        });
        match policy {
            None => Ok(DeviceBandwidthLimits::default()),
            Some(StoredPolicy(policy)) => Ok(serde_json::from_str(&policy)?),
        }
    }

    /// 在设备归属和策略合法性检查通过后保存设备限速
    pub async fn save_device_bandwidth(
        &self,
        device: &str,
        limits: DeviceBandwidthLimits,
    ) -> Result<()> {
        if limits == DeviceBandwidthLimits::default() {
            let statement = self.sql("DELETE FROM device_bandwidth WHERE device=?");
            return native_write!(self, Lane::Management, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*statement))
                    .bind(device)
                    .execute(connection)
                    .await?;
                Ok(())
            });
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
        let statement = self.sql(query);
        let policy = serde_json::to_string(&limits)?;
        native_write!(self, Lane::Management, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(device)
                .bind(&policy)
                .execute(connection)
                .await?;
            Ok(())
        })
    }

    /// 逐批装载已配置的提供设备策略，监听开放前恢复
    pub async fn device_bandwidth_page(
        &self,
        after: &str,
    ) -> Result<Vec<(String, DeviceBandwidthLimits)>> {
        let statement = self.sql(
            "SELECT device,policy FROM device_bandwidth WHERE device>? ORDER BY device LIMIT 128",
        );
        let rows = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(after)
                .fetch_all(pool)
                .await?
        });
        let rows: Vec<DevicePolicy> = rows;
        rows.into_iter()
            .map(|DevicePolicy(device, policy)| Ok((device, serde_json::from_str(&policy)?)))
            .collect()
    }

    /// 读取该账号映射的限速，未设置时使用默认限制
    pub async fn mapping_bandwidth(&self, owner: &str, path: &str) -> Result<BandwidthLimits> {
        let statement = self.sql("SELECT policy FROM mapping_bandwidth WHERE owner=? AND path=?");
        let stored = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        });
        match stored {
            None => Ok(BandwidthLimits::default()),
            Some(StoredPolicy(policy)) => Ok(serde_json::from_str(&policy)?),
        }
    }

    /// 按账号和映射保存限速定义
    pub async fn save_mapping_bandwidth(
        &self,
        owner: &str,
        path: &str,
        limits: BandwidthLimits,
    ) -> Result<()> {
        if limits == BandwidthLimits::default() {
            let statement = self.sql("DELETE FROM mapping_bandwidth WHERE owner=? AND path=?");
            return native_write!(self, Lane::Management, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*statement))
                    .bind(owner)
                    .bind(path)
                    .execute(connection)
                    .await?;
                Ok(())
            });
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
        let statement = self.sql(query);
        let policy = serde_json::to_string(&limits)?;
        native_write!(self, Lane::Management, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .bind(&policy)
                .execute(connection)
                .await?;
            Ok(())
        })
    }

    /// 分批恢复，避免启动时同时给全部持久行分配内存。
    pub async fn mapping_bandwidth_page(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Vec<(String, String, BandwidthLimits)>> {
        let statement = self.sql(
            "SELECT owner,path,policy FROM mapping_bandwidth WHERE owner>? OR (owner=? AND path>?) \
             ORDER BY owner,path LIMIT 128",
        );
        let rows: Vec<MappingPolicy> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(owner)
                .bind(path)
                .fetch_all(pool)
                .await?
        });
        rows.into_iter()
            .map(|MappingPolicy(owner, path, policy)| {
                Ok((owner, path, serde_json::from_str(&policy)?))
            })
            .collect()
    }

    /// 在调用方事务中移除指定映射的限速记录
    pub(crate) async fn remove_mapping_bandwidth(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
    ) -> Result<()> {
        let statement = self.sql("DELETE FROM mapping_bandwidth WHERE owner=? AND path=?");
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .execute(connection)
                .await?;
        });
        Ok(())
    }
}
