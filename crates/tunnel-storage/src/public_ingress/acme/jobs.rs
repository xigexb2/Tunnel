//! 领取到期任务，在租约及配置版本仍有效时发布续签结果。

use super::{DUE, DomainAcmeJob, DomainAcmeOutcome, DomainAcmeScope, POLICY_COLUMNS};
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
            "SELECT host,owner FROM public_domain_acme_policies WHERE {DUE}
             ORDER BY next_attempt_at,host LIMIT 1"
        );
        let select = self.adapt_sql(&due);
        let candidate: Option<DomainAcmeScope> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*select))
                .bind(now)
                .bind(now)
                .fetch_optional(pool)
                .await?
        });
        let Some(DomainAcmeScope { host, owner }) = candidate else {
            return Ok(None);
        };

        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_domain(&mut tx, &host, &owner).await? {
            tx.commit().await?;
            return Ok(None);
        }
        let update = format!(
            "UPDATE public_domain_acme_policies SET claim_id=?,running_until=?,last_attempt_at=?
             WHERE host=? AND owner=? AND {DUE}"
        );
        let update = self.adapt_sql(&update);
        let job = format!(
            "SELECT host,owner,claim_id,sealed_credentials,{POLICY_COLUMNS}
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
            .lock_acme_domain(&mut tx, &job.host, &job.owner)
            .await?
        {
            tx.commit().await?;
            return Ok(false);
        }
        let (success_at, failures, failure_code) = match &outcome {
            DomainAcmeOutcome::Issued(_, _) => (Some(now), 0, None),
            DomainAcmeOutcome::Failed(failure) => (
                None,
                job.policy.failure_count.saturating_add(1),
                Some(failure.as_str()),
            ),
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
        if accepted && let DomainAcmeOutcome::Issued(certificate, material) = outcome {
            ensure!(
                self.replace_domain_certificate(
                    &mut tx,
                    &job.host,
                    &job.owner,
                    certificate,
                    material
                )
                .await?,
                "续签域名在写入证书前已变化"
            );
        }
        tx.commit().await?;
        Ok(accepted)
    }
}
