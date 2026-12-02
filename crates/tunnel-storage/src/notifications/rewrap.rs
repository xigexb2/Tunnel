//! 分批迁移通知密文，保留正在排队或重试中的渠道版本

use super::{NotificationChannel, NotificationCipher};
use crate::{
    Database,
    repository::{native_read, native_write},
    write_queue::Lane,
};
use anyhow::{Result, ensure};

#[derive(Debug)]
pub struct RewrapValidation {
    channel_id: String,
}

impl std::fmt::Display for RewrapValidation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "渠道 {} 的密文或写入代次未通过验证",
            self.channel_id
        )
    }
}

impl std::error::Error for RewrapValidation {}

pub struct RewrapBatch {
    pub active_key_id: String,
    pub scanned: usize,
    pub updated: usize,
    pub conflicts: usize,
    pub next_after_id: Option<String>,
}

impl Database {
    /// 在逐行解密验证之后独立提交，允许任务中断并从游标或头部重新运行
    pub async fn rewrap_notification_keys(
        &self,
        cipher: &NotificationCipher,
        after_id: Option<&str>,
        limit: i64,
        verify_only: bool,
    ) -> Result<RewrapBatch> {
        ensure!((1..=128).contains(&limit), "通知密钥每批扫描上限为 128 条");
        if let Some(id) = after_id {
            ensure!(uuid::Uuid::parse_str(id).is_ok(), "通知密钥迁移游标无效");
        }
        let rows: Vec<NotificationChannel> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM notification_channels WHERE id>? ORDER BY id LIMIT ?",
            )))
            .bind(after_id.unwrap_or_default())
            .bind(limit)
            .fetch_all(pool)
            .await?
        });
        let mut batch = RewrapBatch {
            active_key_id: cipher.active_id().to_owned(),
            scanned: rows.len(),
            updated: 0,
            conflicts: 0,
            next_after_id: (rows.len() as i64 == limit)
                .then(|| rows.last().map(|row| row.id.clone()))
                .flatten(),
        };
        for row in rows {
            let invalid = || RewrapValidation {
                channel_id: row.id.clone(),
            };
            let sealed = cipher.rewrap(&row).map_err(|_| invalid())?;
            let Some(sealed) = sealed else { continue };
            if verify_only {
                return Err(invalid().into());
            }
            // 原密文参与比较，避免两个迁移进程覆盖对方刚提交的密文
            let changed = native_write!(self, Lane::Management, connection, {
                Ok(sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE notification_channels SET sealed_config=? WHERE owner=? AND id=? AND revision=? AND sealed_config=?",
                )))
                .bind(sealed).bind(row.owner).bind(row.id).bind(row.revision).bind(row.sealed_config)
                .execute(connection)
                .await?
                .rows_affected())
            })?;
            if changed == 1 {
                batch.updated += 1
            } else {
                batch.conflicts += 1
            }
        }
        Ok(batch)
    }
}
