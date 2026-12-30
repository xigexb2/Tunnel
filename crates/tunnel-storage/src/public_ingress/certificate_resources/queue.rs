//! 独立证书只为已显式执行的任务建立到期索引，领取时不扫描全量证书或密文。

use super::material::MATERIAL;
use crate::{
    Database, NativeTransaction,
    repository::{native_read, native_transaction},
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub(super) const CONFIG: &str = "public_certificate_issuance";
const DUE: &str = "public_certificate_due";

const fn default_renew_before_days() -> u16 {
    10
}

/// 域名按申请顺序保存，首项为主域名。租约期间索引指向租约到期时刻。
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Schedule {
    pub domains: Vec<String>,
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u16,
    pub next: Option<i64>,
    pub claim: Option<String>,
    pub attempted: Option<i64>,
    pub failures: i64,
    pub last_error: Option<String>,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            renew_before_days: default_renew_before_days(),
            next: None,
            claim: None,
            attempted: None,
            failures: 0,
            last_error: None,
        }
    }
}

impl Schedule {
    pub fn running(&self, now: i64) -> bool {
        self.claim.is_some() && self.next.is_some_and(|at| at > now)
    }

    /// 手动提交和页面展示使用同一保护期。重新保存配置不能绕过上次下单时间。
    pub fn manual_retry_at(&self, now: i64) -> Option<i64> {
        self.attempted
            .map(|at| at.saturating_add(crate::public_ingress::acme::MANUAL_RETRY_COOLDOWN))
            .filter(|at| *at > now)
    }

    pub fn status(&self, now: i64) -> &'static str {
        match self.next {
            None if self.last_error.is_some() => "exhausted",
            None if self.attempted.is_some() => "changed",
            None => "idle",
            Some(_) if self.running(now) => "running",
            Some(at) if at <= now => "scheduled",
            Some(_) if self.last_error.is_some() => "failed",
            Some(_) => "succeeded",
        }
    }

    /// 只有上次成功后排定的时间才是续签计划，排队、失败重试和租约截止时间均不展示为续签。
    pub fn renewal_at(&self, now: i64) -> Option<i64> {
        self.next.filter(|&at| {
            at > now && self.claim.is_none() && self.last_error.is_none() && self.failures == 0
        })
    }
}

// 固定宽度的时间前缀使运行状态二进制主键与到期顺序一致。
fn due_key(at: i64, id: &str) -> String {
    format!("{at:019}:{id}")
}

impl Database {
    pub(super) async fn certificate_schedule(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
    ) -> Result<Schedule> {
        let bytes = self.runtime_value_in(tx, CONFIG, id).await?;
        Ok(bytes
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()?
            .unwrap_or_default())
    }

    pub(super) async fn delete_certificate_state(
        &self,
        tx: &mut NativeTransaction,
        namespace: &str,
        key: &str,
    ) -> Result<()> {
        let sql = self.sql("DELETE FROM runtime_state WHERE namespace=? AND state_key=?");
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(namespace.as_bytes())
                .bind(key.as_bytes())
                .execute(connection)
                .await?;
        });
        Ok(())
    }

    pub(super) async fn clear_issuance_state(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
    ) -> Result<()> {
        if let Some(at) = self.certificate_schedule(tx, id).await?.next {
            self.delete_certificate_state(tx, DUE, &due_key(at, id))
                .await?;
        }
        self.delete_certificate_state(tx, CONFIG, id).await?;
        self.delete_certificate_state(tx, MATERIAL, id).await
    }

    /// 变更任务和索引共用资源写事务，回滚时不残留旧租约或新任务。
    pub(super) async fn save_certificate_schedule(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
        owner: &str,
        previous: Option<i64>,
        schedule: &Schedule,
    ) -> Result<()> {
        if previous != schedule.next {
            if let Some(at) = previous {
                self.delete_certificate_state(tx, DUE, &due_key(at, id))
                    .await?;
            }
            if let Some(at) = schedule.next {
                self.set_runtime_value_in(tx, DUE, &due_key(at, id), owner.as_bytes())
                    .await?;
            }
        }
        self.set_runtime_value_in(tx, CONFIG, id, &serde_json::to_vec(schedule)?)
            .await
    }

    pub(super) async fn due_certificates(&self, now: i64) -> Result<Vec<(String, String)>> {
        // 分号紧随冒号，包含同一秒到期的所有资源。
        let upper = format!("{now:019};");
        let sql = self.sql(
            "SELECT state_key,state_value FROM runtime_state WHERE namespace=? AND state_key<?
             ORDER BY state_key LIMIT 16",
        );
        let rows: Vec<(Vec<u8>, Vec<u8>)> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(DUE.as_bytes())
                .bind(upper.as_bytes())
                .fetch_all(pool)
                .await?
        });
        rows.into_iter()
            .map(|(key, value)| {
                let (_, id) = std::str::from_utf8(&key)?
                    .split_once(':')
                    .context("证书签发索引无效")?;
                Ok((id.to_owned(), String::from_utf8(value)?))
            })
            .collect()
    }
}
