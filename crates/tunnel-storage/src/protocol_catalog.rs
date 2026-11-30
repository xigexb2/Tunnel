//! 持久化内置协议的展示标签，并在同一事务中记录管理员操作

use super::{Backend, Database, row};
use anyhow::Result;
use serde::Serialize;
use sqlx::{Any, Row, Transaction};
use std::collections::HashMap;
use uuid::Uuid;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS protocol_catalog_labels (
    protocol_id VARCHAR(8) PRIMARY KEY, label VARCHAR(60) NOT NULL,
    enabled BIGINT NOT NULL CHECK(enabled IN (0,1))
);
"#;

const IDS: [&str; 8] = [
    "tcp", "udp", "http", "https", "tcpmux", "stcp", "sudp", "xtcp",
];

/// 仅内置协议允许保存展示标签
pub struct ProtocolId(&'static str);

impl ProtocolId {
    pub fn parse(id: &str) -> Option<Self> {
        IDS.into_iter().find(|&known| known == id).map(Self)
    }
}

#[derive(Serialize)]
pub struct ProtocolLabel {
    label: String,
    enabled: bool,
}

impl ProtocolLabel {
    /// 统一去除首尾空白后按 Unicode 字符计数
    pub fn new(label: &str, enabled: bool) -> Option<Self> {
        let trimmed = label.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 60 || label.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self {
            label: trimmed.to_owned(),
            enabled,
        })
    }

    pub fn active_name(&self) -> Option<&str> {
        self.enabled.then_some(self.label.as_str())
    }
}

impl Database {
    pub async fn protocol_labels(&self) -> Result<HashMap<String, ProtocolLabel>> {
        let rows = sqlx::query("SELECT protocol_id,label,enabled FROM protocol_catalog_labels")
            .fetch_all(self.read_pool())
            .await?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    row.try_get("protocol_id")?,
                    ProtocolLabel {
                        label: row::utf8(&row, "label")?,
                        enabled: row.try_get::<i64, _>("enabled")? != 0,
                    },
                ))
            })
            .collect()
    }

    pub async fn save_protocol_label(
        &self,
        id: ProtocolId,
        label: &ProtocolLabel,
        owner: &str,
        now_ms: i64,
    ) -> Result<()> {
        let mut tx = self.begin_write().await?;
        let query = match self.backend {
            Backend::Mysql => {
                "INSERT INTO protocol_catalog_labels(protocol_id,label,enabled) VALUES(?,?,?)
                 ON DUPLICATE KEY UPDATE label=VALUES(label),enabled=VALUES(enabled)"
            }
            _ => {
                "INSERT INTO protocol_catalog_labels(protocol_id,label,enabled) VALUES(?,?,?)
                 ON CONFLICT(protocol_id) DO UPDATE SET label=excluded.label,enabled=excluded.enabled"
            }
        };
        sqlx::query(&self.sql(query))
            .bind(id.0)
            .bind(&label.label)
            .bind(i64::from(label.enabled))
            .execute(&mut **tx)
            .await?;
        self.audit_protocol_label(
            &mut tx,
            &id,
            owner,
            "protocol_label_save",
            if label.enabled { "enabled" } else { "disabled" },
            now_ms,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn reset_protocol_label(
        &self,
        id: ProtocolId,
        owner: &str,
        now_ms: i64,
    ) -> Result<()> {
        let mut tx = self.begin_write().await?;
        let deleted =
            sqlx::query(&self.sql("DELETE FROM protocol_catalog_labels WHERE protocol_id=?"))
                .bind(id.0)
                .execute(&mut **tx)
                .await?;
        if deleted.rows_affected() != 0 {
            self.audit_protocol_label(&mut tx, &id, owner, "protocol_label_reset", "", now_ms)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn audit_protocol_label(
        &self,
        tx: &mut Transaction<'_, Any>,
        id: &ProtocolId,
        owner: &str,
        action: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<()> {
        sqlx::query(&self.sql(
            "INSERT INTO operation_audit(happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version)
             VALUES(?,?,'operation',?,?,'',?,?,'','')",
        ))
        .bind(now_ms)
        .bind(Uuid::new_v4().to_string())
        .bind(owner)
        .bind(id.0)
        .bind(action)
        .bind(reason)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}
