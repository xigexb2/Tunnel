//! 签发诊断按任务租约标识去重。只允许固定代码与统计值，不保存原始签发进程输出。

use super::{DomainAcmeJob, DomainAcmeProvider};
use crate::{
    Database, NativeTransaction,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Row;

/// 每次申请仅保留一条收敛后的订单状态，时间使用服务端 Unix 秒。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DomainAcmeLog {
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub provider: String,
    pub issuer: String,
    pub domain_count: i64,
    pub key_algorithm: String,
    pub status: String,
    pub stage: String,
    pub cleanup: String,
    pub reason: Option<String>,
    pub next_attempt_at: Option<i64>,
}

impl DomainAcmeLog {
    fn validate(&self) -> Result<()> {
        let valid = DomainAcmeProvider::parse(&self.provider).is_ok()
            && matches!(
                self.issuer.as_str(),
                "unknown"
                    | "letsencrypt"
                    | "letsencrypt_staging"
                    | "actalis"
                    | "digicert"
                    | "globalsign"
                    | "google"
                    | "sectigo"
                    | "sslcom"
                    | "zerossl"
                    | "litessl"
                    | "custom"
            )
            && (1..=100).contains(&self.domain_count)
            && matches!(
                self.key_algorithm.as_str(),
                "EC256" | "EC384" | "RSA2048" | "RSA3072" | "RSA4096" | "RSA8192"
            )
            && matches!(
                self.status.as_str(),
                "running" | "issued" | "failed" | "superseded" | "interrupted"
            )
            && (self.status == "running") == self.finished_at.is_none()
            && matches!(
                self.stage.as_str(),
                "prepare"
                    | "order"
                    | "challenge"
                    | "propagation"
                    | "validation"
                    | "download"
                    | "publish"
                    | "complete"
            )
            && matches!(
                self.cleanup.as_str(),
                "not_needed" | "pending" | "completed" | "failed" | "unconfirmed"
            )
            && self.reason.as_deref().is_none_or(valid_reason);
        ensure!(valid, "签发日志包含不支持的诊断状态");
        Ok(())
    }

    fn snapshot(mut self, now: i64) -> Result<Self> {
        self.validate()?;
        if self.finished_at.is_none() && now.saturating_sub(self.started_at) > 600 {
            self.status = "interrupted".into();
            if self.provider != "http01" {
                self.cleanup = "unconfirmed".into();
            }
        }
        Ok(self)
    }
}

fn valid_reason(reason: &str) -> bool {
    matches!(
        reason,
        "credential"
            | "provider"
            | "timeout"
            | "certificate"
            | "unavailable"
            | "dns_present"
            | "dns_propagation"
            | "dns_cleanup"
            | "http_challenge"
            | "acme_unauthorized"
            | "acme_rate_limited"
            | "acme_caa"
            | "acme_eab"
            | "acme_rejected"
            | "acme_connection"
    )
}

impl Database {
    /// 日志单独提交，签发结果可在策略修订、停用或失效后按原任务标识收尾。
    pub async fn save_domain_acme_log(
        &self,
        job: &DomainAcmeJob,
        log: &DomainAcmeLog,
    ) -> Result<()> {
        log.validate()?;
        ensure!(
            log.provider == job.policy.provider.as_str()
                && log.key_algorithm == job.policy.options.key_algorithm
                && log.domain_count == 1 + job.policy.options.additional_domains.len() as i64,
            "签发日志与申请策略不匹配"
        );
        let payload = serde_json::to_string(log)?;
        let mut tx = self.begin_native_write().await?;
        if !self
            .lock_acme_domain(&mut tx, &job.host, &job.owner)
            .await?
        {
            return Ok(());
        }
        // 每个域名在锁内顺序处理，迟到的运行中快照不能覆盖结束记录。
        let select = self.sql(
            "SELECT finished_at FROM public_domain_acme_logs WHERE claim_id=? AND host=? AND owner=?",
        );
        let existing = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar::<_, Option<i64>>(sqlx::AssertSqlSafe(&*select))
                .bind(&job.claim_id)
                .bind(&job.host)
                .bind(&job.owner)
                .fetch_optional(connection)
                .await?
        });
        if existing.is_some_and(|time| time.is_some()) {
            return Ok(());
        }
        let write = self.sql(if existing.is_none() {
            "INSERT INTO public_domain_acme_logs(finished_at,entry_json,started_at,claim_id,host,owner)
             VALUES(?,?,?,?,?,?)"
        } else {
            "UPDATE public_domain_acme_logs SET finished_at=?,entry_json=?,started_at=?
             WHERE claim_id=? AND host=? AND owner=? AND finished_at IS NULL"
        });
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*write))
                .bind(log.finished_at)
                .bind(payload)
                .bind(log.started_at)
                .bind(&job.claim_id)
                .bind(&job.host)
                .bind(&job.owner)
                .execute(connection)
                .await?;
        });
        if existing.is_none() {
            self.trim_acme_logs(&mut tx, job).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// 以开始时间和唯一任务编号确定第 51 项，避免同秒任务被批量误删。
    async fn trim_acme_logs(&self, tx: &mut NativeTransaction, job: &DomainAcmeJob) -> Result<()> {
        let boundary = self.sql(
            "SELECT started_at,claim_id FROM public_domain_acme_logs WHERE host=? AND owner=?
             ORDER BY started_at DESC,claim_id DESC LIMIT 1 OFFSET 50",
        );
        let prune = self.sql(
            "DELETE FROM public_domain_acme_logs WHERE host=? AND owner=?
             AND (started_at<? OR (started_at=? AND claim_id<=?))",
        );
        native_transaction!(tx, connection, {
            if let Some(row) = sqlx::query(sqlx::AssertSqlSafe(&*boundary))
                .bind(&job.host)
                .bind(&job.owner)
                .fetch_optional(&mut *connection)
                .await?
            {
                let at: i64 = row.try_get("started_at")?;
                let claim: String = row.try_get_unchecked("claim_id")?;
                sqlx::query(sqlx::AssertSqlSafe(&*prune))
                    .bind(&job.host)
                    .bind(&job.owner)
                    .bind(at)
                    .bind(at)
                    .bind(claim)
                    .execute(connection)
                    .await?;
            }
        });
        Ok(())
    }

    /// 同一账号下的活动附加域名查看整组历史，策略已移除时仍可由原主域名查看。
    pub async fn domain_acme_logs(&self, host: &str, owner: &str) -> Result<Vec<DomainAcmeLog>> {
        let select = self.sql(
            "SELECT l.entry_json FROM public_domains d
             LEFT JOIN public_domain_acme_members m ON m.host=d.host AND m.owner=d.owner
             JOIN public_domain_acme_logs l ON l.host=COALESCE(m.policy_host,d.host) AND l.owner=d.owner
             WHERE d.host=? AND d.owner=?
             ORDER BY l.started_at DESC,l.claim_id DESC LIMIT 50"
        );
        let now = tunnel_pki::now();
        native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*select))
                .bind(host)
                .bind(owner)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    let entry: String = row.try_get_unchecked("entry_json")?;
                    serde_json::from_str::<DomainAcmeLog>(&entry)?.snapshot(now)
                })
                .collect::<Result<Vec<_>>>()
        })
    }
}
