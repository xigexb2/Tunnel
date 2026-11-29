//! 流量时间桶、审计记录和任务运行的持久化接口。

use crate::{Backend, Database};
use anyhow::{Context, Result};
use serde::Serialize;
use sqlx::{Any, Execute, FromRow, QueryBuilder};
use uuid::Uuid;

mod direct;
pub use direct::{DirectTransfer, flow_buckets};

pub(crate) const HISTORY_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS flow_batches (id VARCHAR(36) PRIMARY KEY, sampled_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS flow_history (
    period VARCHAR(8) NOT NULL, owner VARCHAR(40) NOT NULL, device VARCHAR(36) NOT NULL,
    bucket BIGINT NOT NULL, bytes_up BIGINT NOT NULL, bytes_down BIGINT NOT NULL,
    datagrams_up BIGINT NOT NULL, datagrams_down BIGINT NOT NULL,
    PRIMARY KEY(period,owner,device,bucket)
);
CREATE TABLE IF NOT EXISTS flow_direct_transfers (
    access_id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, device VARCHAR(36) NOT NULL,
    started_at BIGINT NOT NULL, bytes_up BIGINT NOT NULL, bytes_down BIGINT NOT NULL,
    finished BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS flow_direct_history (
    period VARCHAR(8) NOT NULL, owner VARCHAR(40) NOT NULL, device VARCHAR(36) NOT NULL,
    bucket BIGINT NOT NULL, bytes_up BIGINT NOT NULL, bytes_down BIGINT NOT NULL,
    starts BIGINT NOT NULL, finishes BIGINT NOT NULL,
    PRIMARY KEY(period,owner,device,bucket)
);
CREATE TABLE IF NOT EXISTS operation_audit (
    happened_at BIGINT NOT NULL, id VARCHAR(36) NOT NULL, category VARCHAR(16) NOT NULL,
    owner VARCHAR(40) NOT NULL, subject VARCHAR(96) NOT NULL, source_addr VARCHAR(80) NOT NULL,
    action VARCHAR(20) NOT NULL, reason VARCHAR(48) NOT NULL, generation VARCHAR(36) NOT NULL,
    protocol_version VARCHAR(32) NOT NULL, PRIMARY KEY(happened_at,id)
);
CREATE TABLE IF NOT EXISTS operation_jobs (
    id VARCHAR(40) PRIMARY KEY, cron VARCHAR(140) NOT NULL, timezone VARCHAR(64) NOT NULL,
    enabled BIGINT NOT NULL, next_at BIGINT NOT NULL, revision BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS operation_job_runs (
    id VARCHAR(36) PRIMARY KEY, job_id VARCHAR(40) NOT NULL, trigger_type VARCHAR(12) NOT NULL,
    scheduled_at BIGINT NOT NULL, started_at BIGINT NOT NULL, finished_at BIGINT NOT NULL,
    status VARCHAR(16) NOT NULL, result_text VARCHAR(200) NOT NULL,
    UNIQUE(job_id,trigger_type,scheduled_at)
);
"#;

#[derive(Default, Clone, Copy)]
pub struct Sample {
    pub up: i64,
    pub down: i64,
    pub datagrams_up: i64,
    pub datagrams_down: i64,
}

impl Sample {
    pub fn is_empty(self) -> bool {
        self.up == 0 && self.down == 0 && self.datagrams_up == 0 && self.datagrams_down == 0
    }

    pub fn add(&mut self, rhs: Self) {
        self.up = self.up.saturating_add(rhs.up);
        self.down = self.down.saturating_add(rhs.down);
        self.datagrams_up = self.datagrams_up.saturating_add(rhs.datagrams_up);
        self.datagrams_down = self.datagrams_down.saturating_add(rhs.datagrams_down);
    }
}

pub type TrafficSample = (String, String, Sample);

pub struct FlowBatch {
    pub id: Uuid,
    pub at: i64,
    pub buckets: [(&'static str, i64); 4],
    pub data: Vec<TrafficSample>,
}

#[derive(FromRow)]
pub struct ReportRow {
    pub owner: String,
    pub device: String,
    pub bucket: i64,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub datagrams_up: i64,
    pub datagrams_down: i64,
    pub unsettled: i64,
}

impl ReportRow {
    pub fn has_recorded_bytes(&self, direct: bool) -> bool {
        !direct || self.unsettled == 0 || self.bytes_up != 0 || self.bytes_down != 0
    }
}

pub struct ReportFilter<'a> {
    pub period: &'a str,
    pub scope: Option<&'a str>,
    pub device: Option<&'a str>,
    pub by_device: bool,
    pub direct: bool,
    pub from: i64,
    pub until: i64,
}

#[derive(FromRow, Serialize, Clone)]
pub struct AuditRow {
    pub happened_at: i64,
    pub id: String,
    pub category: String,
    pub owner: String,
    pub subject: String,
    pub source_addr: String,
    pub action: String,
    pub reason: String,
    pub generation: String,
    pub protocol_version: String,
}

#[derive(FromRow, Serialize)]
pub struct OperationJob {
    pub id: String,
    pub cron: String,
    pub timezone: String,
    pub enabled: i64,
    pub next_at: i64,
    pub revision: i64,
}

#[derive(FromRow, Serialize)]
pub struct JobRun {
    pub id: String,
    pub job_id: String,
    pub trigger_type: String,
    pub scheduled_at: i64,
    pub started_at: i64,
    pub finished_at: i64,
    pub status: String,
    pub result_text: String,
}

impl Database {
    pub async fn save_flow_batch(&self, batch: &FlowBatch) -> Result<()> {
        if batch.data.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        let id = batch.id.to_string();
        let clause = match self.backend {
            Backend::Mysql => "INSERT IGNORE INTO flow_batches(id,sampled_at) VALUES(?,?)",
            _ => "INSERT INTO flow_batches(id,sampled_at) VALUES(?,?) ON CONFLICT(id) DO NOTHING",
        };
        let claimed = sqlx::query(&self.sql(clause))
            .bind(id)
            .bind(batch.at)
            .execute(&mut *tx)
            .await?;
        if claimed.rows_affected() == 0 {
            return Ok(());
        }
        let suffix = match self.backend {
            Backend::Mysql => {
                " ON DUPLICATE KEY UPDATE bytes_up=bytes_up+VALUES(bytes_up), bytes_down=bytes_down+VALUES(bytes_down), datagrams_up=datagrams_up+VALUES(datagrams_up), datagrams_down=datagrams_down+VALUES(datagrams_down)"
            }
            _ => {
                " ON CONFLICT(period,owner,device,bucket) DO UPDATE SET bytes_up=flow_history.bytes_up+excluded.bytes_up, bytes_down=flow_history.bytes_down+excluded.bytes_down, datagrams_up=flow_history.datagrams_up+excluded.datagrams_up, datagrams_down=flow_history.datagrams_down+excluded.datagrams_down"
            }
        };
        // 每批控制在 SQLite 的保守参数上限内，水位和各时间桶在同一事务提交。
        for chunk in batch.data.chunks(30) {
            let mut query = QueryBuilder::<Any>::new(
                "INSERT INTO flow_history(period,owner,device,bucket,bytes_up,bytes_down,datagrams_up,datagrams_down) ",
            );
            query.push_values(
                chunk
                    .iter()
                    .flat_map(|row| batch.buckets.iter().map(move |bucket| (row, bucket))),
                |mut list, ((owner, device, sample), (period, bucket))| {
                    list.push_bind(*period)
                        .push_bind(owner)
                        .push_bind(device)
                        .push_bind(*bucket);
                    list.push_bind(sample.up)
                        .push_bind(sample.down)
                        .push_bind(sample.datagrams_up)
                        .push_bind(sample.datagrams_down);
                },
            );
            query.push(suffix);
            let adapted = self.adapt_sql(query.sql()).into_owned();
            let arguments = query
                .build()
                .take_arguments()
                .map_err(sqlx::Error::Encode)?
                .context("缺少批量写入参数")?;
            sqlx::query_with(&adapted, arguments)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn flow_report(&self, input: ReportFilter<'_>) -> Result<Vec<ReportRow>> {
        let statement = if input.direct {
            "SELECT owner,device,bucket,bytes_up,bytes_down,bytes_up-bytes_up AS datagrams_up,bytes_down-bytes_down AS datagrams_down,starts-finishes AS unsettled FROM flow_direct_history WHERE period="
        } else {
            "SELECT owner,device,bucket,bytes_up,bytes_down,datagrams_up,datagrams_down,bytes_up-bytes_up AS unsettled FROM flow_history WHERE period="
        };
        let mut query = QueryBuilder::<Any>::new(statement);
        query.push_bind(input.period);
        match input.device {
            Some(device) => {
                query.push(" AND device=").push_bind(device);
            }
            None if input.by_device => {
                query.push(" AND device<>''");
            }
            None => {
                query.push(" AND device=''");
            }
        }
        if let Some(owner) = input.scope {
            query.push(" AND owner=").push_bind(owner);
        }
        query
            .push(" AND bucket>=")
            .push_bind(input.from)
            .push(" AND bucket<")
            .push_bind(input.until);
        query.push(" ORDER BY bucket DESC,owner,device LIMIT 5001");
        let adapted = self.adapt_sql(query.sql()).into_owned();
        let arguments = query
            .build()
            .take_arguments()
            .map_err(sqlx::Error::Encode)?
            .context("缺少历史查询参数")?;
        Ok(sqlx::query_as_with(&adapted, arguments)
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn device_owner(&self, device: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar(&self.sql("SELECT owner FROM device_owners WHERE device=?"))
                .bind(device)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn save_audit(&self, events: &[AuditRow]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let suffix = match self.backend {
            Backend::Mysql => " ON DUPLICATE KEY UPDATE id=VALUES(id)",
            _ => " ON CONFLICT(happened_at,id) DO NOTHING",
        };
        for chunk in events.chunks(90) {
            let mut query = QueryBuilder::<Any>::new(
                "INSERT INTO operation_audit(happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version) ",
            );
            query.push_values(chunk, |mut list, event| {
                list.push_bind(event.happened_at)
                    .push_bind(&event.id)
                    .push_bind(&event.category)
                    .push_bind(&event.owner)
                    .push_bind(&event.subject)
                    .push_bind(&event.source_addr)
                    .push_bind(&event.action)
                    .push_bind(&event.reason)
                    .push_bind(&event.generation)
                    .push_bind(&event.protocol_version);
            });
            query.push(suffix);
            let adapted = self.adapt_sql(query.sql()).into_owned();
            let arguments = query
                .build()
                .take_arguments()
                .map_err(sqlx::Error::Encode)?
                .context("缺少批量写入参数")?;
            sqlx::query_with(&adapted, arguments)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn audit(
        &self,
        category: &str,
        scope: Option<&str>,
        before: Option<(i64, &str)>,
        limit: i64,
    ) -> Result<Vec<AuditRow>> {
        let mut query = QueryBuilder::<Any>::new("SELECT * FROM operation_audit WHERE category=");
        query.push_bind(category);
        if let Some(owner) = scope {
            query.push(" AND owner=").push_bind(owner);
        }
        if let Some((at, id)) = before {
            query
                .push(" AND (happened_at<")
                .push_bind(at)
                .push(" OR (happened_at=")
                .push_bind(at)
                .push(" AND id<")
                .push_bind(id)
                .push("))");
        }
        query
            .push(" ORDER BY happened_at DESC,id DESC LIMIT ")
            .push_bind(limit);
        let adapted = self.adapt_sql(query.sql()).into_owned();
        let arguments = query
            .build()
            .take_arguments()
            .map_err(sqlx::Error::Encode)?
            .context("缺少历史查询参数")?;
        Ok(sqlx::query_as_with(&adapted, arguments)
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn seed_job(&self, job: &OperationJob) -> Result<()> {
        let sql = match self.backend {
            Backend::Mysql => {
                "INSERT INTO operation_jobs(id,cron,timezone,enabled,next_at,revision) VALUES(?,?,?,?,?,?) ON DUPLICATE KEY UPDATE id=VALUES(id)"
            }
            _ => {
                "INSERT INTO operation_jobs(id,cron,timezone,enabled,next_at,revision) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING"
            }
        };
        sqlx::query(&self.sql(sql))
            .bind(&job.id)
            .bind(&job.cron)
            .bind(&job.timezone)
            .bind(job.enabled)
            .bind(job.next_at)
            .bind(job.revision)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn jobs(&self) -> Result<Vec<OperationJob>> {
        Ok(sqlx::query_as("SELECT * FROM operation_jobs ORDER BY id")
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn job(&self, id: &str) -> Result<Option<OperationJob>> {
        Ok(
            sqlx::query_as(&self.sql("SELECT * FROM operation_jobs WHERE id=?"))
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn update_job(&self, job: &OperationJob) -> Result<bool> {
        let n = sqlx::query(&self.sql("UPDATE operation_jobs SET cron=?,timezone=?,enabled=?,next_at=?,revision=revision+1 WHERE id=? AND revision=?"))
            .bind(&job.cron).bind(&job.timezone).bind(job.enabled).bind(job.next_at).bind(&job.id).bind(job.revision)
            .execute(&self.pool).await?.rows_affected();
        Ok(n > 0)
    }

    pub async fn start_job(
        &self,
        job: &OperationJob,
        run: &JobRun,
        next: Option<i64>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        if let Some(next) = next {
            let changed = sqlx::query(&self.sql("UPDATE operation_jobs SET next_at=? WHERE id=? AND enabled=1 AND revision=? AND next_at=?"))
                .bind(next).bind(&job.id).bind(job.revision).bind(job.next_at)
                .execute(&mut *tx).await?.rows_affected();
            if changed == 0 {
                return Ok(false);
            }
        }
        sqlx::query(&self.sql("INSERT INTO operation_job_runs(id,job_id,trigger_type,scheduled_at,started_at,finished_at,status,result_text) VALUES(?,?,?,?,?,?,?,?)"))
            .bind(&run.id).bind(&run.job_id).bind(&run.trigger_type).bind(run.scheduled_at).bind(run.started_at)
            .bind(run.finished_at).bind(&run.status).bind(&run.result_text).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn finish_job(&self, run: &JobRun) -> Result<()> {
        sqlx::query(&self.sql("UPDATE operation_job_runs SET finished_at=?,status=?,result_text=? WHERE id=? AND status='running'"))
            .bind(run.finished_at).bind(&run.status).bind(&run.result_text).bind(&run.id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn recover_jobs(&self, now: i64) -> Result<()> {
        sqlx::query(&self.sql("UPDATE operation_job_runs SET finished_at=?,status='interrupted',result_text=? WHERE status='running'"))
            .bind(now).bind("服务进程结束，等待下一次调度").execute(&self.pool).await?;
        Ok(())
    }

    pub async fn job_runs(&self, limit: i64) -> Result<Vec<JobRun>> {
        Ok(sqlx::query_as(
            &self.sql("SELECT * FROM operation_job_runs ORDER BY started_at DESC,id DESC LIMIT ?"),
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn clean_history(&self, now: i64) -> Result<u64> {
        const DAY: i64 = 86_400_000;
        let mut count = 0;
        // 粗粒度数据在采样事务中已汇总，可以独立清理细粒度记录。
        for (period, days) in [("minute", 7), ("hour", 90), ("day", 730)] {
            let cutoff = now - days * DAY;
            let keys: Vec<(String, String, i64)> = sqlx::query_as(&self.sql("SELECT owner,device,bucket FROM flow_history WHERE period=? AND bucket<? LIMIT 500"))
                .bind(period).bind(cutoff).fetch_all(&self.pool).await?;
            let mut tx = self.pool.begin().await?;
            for (owner, device, bucket) in keys {
                count += sqlx::query(&self.sql(
                    "DELETE FROM flow_history WHERE period=? AND owner=? AND device=? AND bucket=?",
                ))
                .bind(period)
                .bind(owner)
                .bind(device)
                .bind(bucket)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            }
            tx.commit().await?;
            count += self.clean_direct_buckets(period, cutoff).await?;
        }
        count += self.clean_direct_transfers(now - 7 * DAY).await?;
        let audit_keys: Vec<(i64, String)> = sqlx::query_as(
            &self.sql("SELECT happened_at,id FROM operation_audit WHERE happened_at<? LIMIT 500"),
        )
        .bind(now - 90 * DAY)
        .fetch_all(&self.pool)
        .await?;
        let mut tx = self.pool.begin().await?;
        for (at, id) in audit_keys {
            count +=
                sqlx::query(&self.sql("DELETE FROM operation_audit WHERE happened_at=? AND id=?"))
                    .bind(at)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
        }
        for (query, threshold) in [
            (
                "SELECT id FROM flow_batches WHERE sampled_at<? LIMIT 500",
                now - 7 * DAY,
            ),
            (
                "SELECT id FROM operation_job_runs WHERE started_at<? AND status<>'running' LIMIT 500",
                now - 90 * DAY,
            ),
        ] {
            let delete = if query.contains("flow_batches") {
                "DELETE FROM flow_batches WHERE id=?"
            } else {
                "DELETE FROM operation_job_runs WHERE id=?"
            };
            let ids: Vec<String> = sqlx::query_scalar(&self.sql(query))
                .bind(threshold)
                .fetch_all(&mut *tx)
                .await?;
            for id in ids {
                count += sqlx::query(&self.sql(delete))
                    .bind(id)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            }
        }
        tx.commit().await?;
        Ok(count)
    }
}
