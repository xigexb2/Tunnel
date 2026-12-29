//! 领取到期任务，在租约及配置版本仍有效时发布续签结果。

use super::{
    AcmeOptions, DUE, DomainAcmeJob, DomainAcmeOutcome, DomainAcmeScope, POLICY_COLUMNS,
    UNBOUND_GROUP,
};
use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use uuid::Uuid;

impl Database {
    pub async fn claim_domain_acme_job(
        &self,
        now: i64,
        lease_secs: i64,
    ) -> Result<Option<DomainAcmeJob>> {
        ensure!((1..=3_600).contains(&lease_secs), "续签任务租期无效");
        let due = format!(
            "SELECT host,owner,revision,failure_count,issue_options
             FROM public_domain_acme_policies WHERE {DUE} AND {UNBOUND_GROUP}
             ORDER BY next_attempt_at,host LIMIT 16"
        );
        let select = self.adapt_sql(&due);
        let candidates: Vec<DomainAcmeScope> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*select))
                .bind(now)
                .bind(now)
                .fetch_all(pool)
                .await?
        });
        // 旧库中已超出新限额的任务到期时就地暂停，继续检查同批其他任务。
        for candidate in candidates {
            if let Some(job) = self.try_claim_acme_job(candidate, now, lease_secs).await? {
                return Ok(Some(job));
            }
        }
        Ok(None)
    }

    async fn try_claim_acme_job(
        &self,
        candidate: DomainAcmeScope,
        now: i64,
        lease_secs: i64,
    ) -> Result<Option<DomainAcmeJob>> {
        let DomainAcmeScope {
            host,
            owner,
            revision,
            failure_count,
            issue_options,
        } = candidate;
        let exhausted = failure_count > 0
            && failure_count
                > i64::from(serde_json::from_str::<AcmeOptions>(&issue_options)?.max_retries);
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, &owner).await?
            || !self.lock_acme_domain(&mut tx, &host, &owner).await?
        {
            tx.commit().await?;
            return Ok(None);
        }
        // 读取候选后可能发生手动重试、配置变更或同名重建，只有同一版本和失败次数可更新。
        let condition = format!(
            "WHERE host=? AND owner=? AND revision=? AND failure_count=? AND issue_options=?
             AND {DUE} AND {UNBOUND_GROUP}"
        );
        if exhausted {
            let pause = format!(
                "UPDATE public_domain_acme_policies SET claim_id=NULL,running_until=NULL,
                 next_attempt_at=? {condition}"
            );
            let pause = self.adapt_sql(&pause);
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*pause))
                    .bind(i64::MAX)
                    .bind(&host)
                    .bind(&owner)
                    .bind(revision)
                    .bind(failure_count)
                    .bind(&issue_options)
                    .bind(now)
                    .bind(now)
                    .execute(connection)
                    .await?;
            });
            tx.commit().await?;
            return Ok(None);
        }
        let update = format!(
            "UPDATE public_domain_acme_policies SET claim_id=?,running_until=?,last_attempt_at=? {condition}"
        );
        let update = self.adapt_sql(&update);
        let job = format!(
            "SELECT host,owner,claim_id,{POLICY_COLUMNS}
             FROM public_domain_acme_policies WHERE host=? AND owner=? AND claim_id=?"
        );
        let select = self.adapt_sql(&job);
        let token = Uuid::new_v4().to_string();
        let job = native_transaction!(&mut tx, connection, {
            let claimed = sqlx::query(sqlx::AssertSqlSafe(&*update))
                .bind(&token)
                .bind(now.saturating_add(lease_secs))
                .bind(now)
                .bind(&host)
                .bind(&owner)
                .bind(revision)
                .bind(failure_count)
                .bind(&issue_options)
                .bind(now)
                .bind(now)
                .execute(&mut *connection)
                .await?
                .rows_affected()
                == 1;
            if claimed {
                Some(
                    sqlx::query_as(sqlx::AssertSqlSafe(&*select))
                        .bind(&host)
                        .bind(&owner)
                        .bind(&token)
                        .fetch_one(connection)
                        .await?,
                )
            } else {
                None
            }
        });
        tx.commit().await?;
        Ok(job)
    }

    pub async fn finish_domain_acme_job(
        &self,
        job: &DomainAcmeJob,
        now: i64,
        next_attempt_at: i64,
        outcome: DomainAcmeOutcome<'_>,
    ) -> Result<bool> {
        ensure!(next_attempt_at > now, "续签任务的下次执行时间无效");
        let mut tx = self.begin_native_write().await?;
        if !self
            .lock_acme_group(&mut tx, &job.owner, &job.host, &job.policy.options)
            .await?
        {
            tx.commit().await?;
            return Ok(false);
        }
        let (success_at, failures, failure_code) = match &outcome {
            DomainAcmeOutcome::Issued(_) => (Some(now), 0, None),
            DomainAcmeOutcome::Failed(failure) => (
                None,
                job.policy.failure_count.saturating_add(1),
                Some(failure.as_str()),
            ),
        };
        let next_attempt_at = if failures > i64::from(job.policy.options.max_retries) {
            i64::MAX
        } else {
            next_attempt_at
        };
        let finish = self.sql(
            "UPDATE public_domain_acme_policies SET next_attempt_at=?,
             last_success_at=COALESCE(?,last_success_at),failure_count=?,last_error=?,
             claim_id=NULL,running_until=NULL WHERE host=? AND owner=? AND claim_id=?
             AND revision=? AND enabled=1 AND running_until>?",
        );
        let release = self.sql(
            "UPDATE public_domain_acme_policies SET claim_id=NULL,running_until=NULL
             WHERE host=? AND owner=? AND claim_id=?",
        );
        let accepted = native_transaction!(&mut tx, connection, {
            let finished = sqlx::query(sqlx::AssertSqlSafe(&*finish))
                .bind(next_attempt_at)
                .bind(success_at)
                .bind(failures)
                .bind(failure_code)
                .bind(&job.host)
                .bind(&job.owner)
                .bind(&job.claim_id)
                .bind(job.policy.revision)
                .bind(now)
                .execute(&mut *connection)
                .await?
                .rows_affected()
                == 1;
            if !finished {
                // 配置变更后释放旧任务，晚到结果无法释放其他进程领取的新任务。
                sqlx::query(sqlx::AssertSqlSafe(&*release))
                    .bind(&job.host)
                    .bind(&job.owner)
                    .bind(&job.claim_id)
                    .execute(connection)
                    .await?;
            }
            finished
        });
        if accepted && let DomainAcmeOutcome::Issued(members) = outcome {
            self.publish_acme_group(&mut tx, job, members).await?;
        }
        tx.commit().await?;
        Ok(accepted)
    }
}
