//! 以签发配置版本、资源版本和租约标识共同约束独立证书订单。

use super::{CertificateAcmeMaterial, issuance::challenge, queue::Schedule};
use crate::{AcmeOptions, Database, DomainAcmeFailure, DomainAcmeProvider, NativeTransaction};
use anyhow::{Result, ensure};
use uuid::Uuid;

/// 领取后仅携带本次订单所需的数据，不持有数据库事务或明文密钥。
pub struct CertificateAcmeJob {
    pub owner: String,
    pub certificate_id: String,
    pub domains: Vec<String>,
    pub renew_before_days: u16,
    pub provider: DomainAcmeProvider,
    pub email: String,
    pub sealed_credentials: Option<String>,
    pub failure_count: i64,
    pub revision: i64,
    pub resource_revision: i64,
    pub claim_id: String,
}

impl Database {
    /// 只有用户显式执行才进入自动续签周期。重复请求不重复排队。
    pub async fn schedule_public_certificate_issuance(
        &self,
        id: &str,
        owner: &str,
        revision: i64,
        now: i64,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        let Some(config) = self.lock_certificate_config(&mut tx, id, owner).await? else {
            return Ok(false);
        };
        if config.source != "acme" || !config.enabled || config.revision != revision {
            return Ok(false);
        }
        let mut schedule = self.certificate_schedule(&mut tx, id).await?;
        if schedule.domains.is_empty()
            || schedule.running(now)
            || schedule.next.is_some_and(|at| at <= now)
            || schedule.manual_retry_at(now).is_some()
            || !self
                .certificate_names_allowed(&mut tx, owner, &schedule.domains)
                .await?
        {
            return Ok(false);
        }
        let previous = schedule.next.replace(now);
        schedule.claim = None;
        schedule.failures = 0;
        schedule.last_error = None;
        self.save_certificate_schedule(&mut tx, id, owner, previous, &schedule)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// 候选查询不占用写锁；在同一写事务内重新确认到期时间并换发租约。
    pub async fn claim_certificate_acme_job(
        &self,
        now: i64,
        lease_secs: i64,
    ) -> Result<Option<CertificateAcmeJob>> {
        ensure!((1..=3600).contains(&lease_secs), "证书签发任务租期无效");
        for (id, owner) in self.due_certificates(now).await? {
            let mut tx = self.begin_native_write().await?;
            let Some(config) = self.lock_certificate_config(&mut tx, &id, &owner).await? else {
                continue;
            };
            let mut schedule = self.certificate_schedule(&mut tx, &id).await?;
            if schedule.next.is_none_or(|at| at > now) {
                continue;
            }
            let previous = schedule.next;
            // 租约到期仍未提交按一次失败计，避免进程反复崩溃时无限下单。
            if schedule.claim.take().is_some() {
                schedule.failures = schedule.failures.saturating_add(1);
                schedule.last_error = Some(DomainAcmeFailure::Timeout.as_str().into());
            }
            let allowed = config.source == "acme"
                && config.enabled
                && self
                    .certificate_names_allowed(&mut tx, &owner, &schedule.domains)
                    .await?;
            if !allowed {
                schedule.last_error = Some(DomainAcmeFailure::Unavailable.as_str().into());
            }
            if schedule.failures > i64::from(AcmeOptions::default().max_retries) || !allowed {
                schedule.next = None;
                self.save_certificate_schedule(&mut tx, &id, &owner, previous, &schedule)
                    .await?;
                tx.commit().await?;
                continue;
            }
            let provider = challenge(
                config.provider.as_deref().unwrap_or_default(),
                config.dns_provider.as_deref(),
            )?;
            let claim_id = Uuid::new_v4().to_string();
            schedule.claim = Some(claim_id.clone());
            schedule.next = Some(now.saturating_add(lease_secs));
            schedule.attempted = Some(now);
            self.save_certificate_schedule(&mut tx, &id, &owner, previous, &schedule)
                .await?;
            tx.commit().await?;
            return Ok(Some(CertificateAcmeJob {
                owner,
                certificate_id: id,
                domains: schedule.domains,
                renew_before_days: schedule.renew_before_days,
                provider,
                email: config.email.unwrap_or_default(),
                sealed_credentials: config.credentials,
                failure_count: schedule.failures,
                revision: config.revision,
                resource_revision: config.resource_revision,
                claim_id,
            }));
        }
        Ok(None)
    }

    async fn claimed_schedule(
        &self,
        tx: &mut NativeTransaction,
        job: &CertificateAcmeJob,
        now: i64,
    ) -> Result<Option<Schedule>> {
        let schedule = self.certificate_schedule(tx, &job.certificate_id).await?;
        Ok((schedule.claim.as_deref() == Some(job.claim_id.as_str())
            && schedule.running(now)
            && schedule.domains == job.domains)
            .then_some(schedule))
    }

    /// 绑定变更导致发布回滚时暂停该租约，避免再次向外部机构申请同一证书。
    async fn pause_rejected_certificate(&self, job: &CertificateAcmeJob, now: i64) -> Result<()> {
        let mut tx = self.begin_native_write().await?;
        let id = &job.certificate_id;
        if let Some(config) = self
            .lock_certificate_config(&mut tx, id, &job.owner)
            .await?
            && config.source == "acme"
            && config.revision == job.revision
            && let Some(mut schedule) = self.claimed_schedule(&mut tx, job, now).await?
        {
            let previous = schedule.next.take();
            schedule.claim = None;
            schedule.last_error = Some(DomainAcmeFailure::Certificate.as_str().into());
            self.save_certificate_schedule(&mut tx, id, &job.owner, previous, &schedule)
                .await?;
            tx.commit().await?;
        }
        Ok(())
    }

    /// 材料、状态、重试时间及新索引同时提交；旧租约不能覆盖新配置。
    pub async fn finish_certificate_acme_job(
        &self,
        job: &CertificateAcmeJob,
        now: i64,
        next: i64,
        outcome: Result<&CertificateAcmeMaterial, DomainAcmeFailure>,
    ) -> Result<bool> {
        ensure!(next > now, "证书签发下次执行时间无效");
        let mut tx = self.begin_native_write().await?;
        let id = &job.certificate_id;
        let owner = &job.owner;
        let Some(config) = self.lock_certificate_config(&mut tx, id, owner).await? else {
            return Ok(false);
        };
        if config.source != "acme" || config.revision != job.revision || !config.enabled {
            return Ok(false);
        }
        let Some(mut schedule) = self.claimed_schedule(&mut tx, job, now).await? else {
            return Ok(false);
        };
        let previous = schedule.next;
        if config.resource_revision != job.resource_revision
            || !self
                .certificate_names_allowed(&mut tx, owner, &schedule.domains)
                .await?
        {
            drop(tx);
            self.pause_rejected_certificate(job, now).await?;
            return Ok(false);
        }
        match outcome {
            Ok(material) => {
                let published = self
                    .publish_certificate_material(&mut tx, id, owner, &config, material)
                    .await;
                if !matches!(published, Ok(true)) {
                    drop(tx);
                    self.pause_rejected_certificate(job, now).await?;
                    return published;
                }
                schedule.failures = 0;
                schedule.last_error = None;
            }
            Err(error) => {
                schedule.failures = schedule.failures.saturating_add(1);
                schedule.last_error = Some(error.as_str().into());
            }
        }
        schedule.claim = None;
        schedule.next = (next != i64::MAX
            && schedule.failures <= i64::from(AcmeOptions::default().max_retries))
        .then_some(next);
        self.save_certificate_schedule(&mut tx, id, owner, previous, &schedule)
            .await?;
        tx.commit().await?;
        Ok(true)
    }
}
