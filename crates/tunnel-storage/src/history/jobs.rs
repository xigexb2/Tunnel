//! 调度配置、任务领取与执行记录。

use crate::{Backend, Database};
use anyhow::Result;
use serde::Serialize;
use sqlx::FromRow;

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
            .execute(&mut *self.write_connection().await?)
            .await?;
        Ok(())
    }

    pub async fn jobs(&self) -> Result<Vec<OperationJob>> {
        Ok(sqlx::query_as("SELECT * FROM operation_jobs ORDER BY id")
            .fetch_all(self.read_pool())
            .await?)
    }

    pub async fn job(&self, id: &str) -> Result<Option<OperationJob>> {
        Ok(
            sqlx::query_as(&self.sql("SELECT * FROM operation_jobs WHERE id=?"))
                .bind(id)
                .fetch_optional(self.read_pool())
                .await?,
        )
    }

    pub async fn update_job(&self, job: &OperationJob) -> Result<bool> {
        let n = sqlx::query(&self.sql("UPDATE operation_jobs SET cron=?,timezone=?,enabled=?,next_at=?,revision=revision+1 WHERE id=? AND revision=?"))
            .bind(&job.cron).bind(&job.timezone).bind(job.enabled).bind(job.next_at).bind(&job.id).bind(job.revision)
            .execute(&mut *self.write_connection().await?).await?.rows_affected();
        Ok(n > 0)
    }

    pub async fn start_job(
        &self,
        job: &OperationJob,
        run: &JobRun,
        next: Option<i64>,
    ) -> Result<bool> {
        let mut tx = self.begin_traffic_write().await?;
        if let Some(next) = next {
            let changed = sqlx::query(&self.sql("UPDATE operation_jobs SET next_at=? WHERE id=? AND enabled=1 AND revision=? AND next_at=?"))
                .bind(next).bind(&job.id).bind(job.revision).bind(job.next_at)
                .execute(&mut **tx).await?.rows_affected();
            if changed == 0 {
                return Ok(false);
            }
        }
        sqlx::query(&self.sql("INSERT INTO operation_job_runs(id,job_id,trigger_type,scheduled_at,started_at,finished_at,status,result_text) VALUES(?,?,?,?,?,?,?,?)"))
            .bind(&run.id).bind(&run.job_id).bind(&run.trigger_type).bind(run.scheduled_at).bind(run.started_at)
            .bind(run.finished_at).bind(&run.status).bind(&run.result_text).execute(&mut **tx).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn finish_job(&self, run: &JobRun) -> Result<()> {
        let mut tx = self.begin_traffic_write().await?;
        self.store_job_outcome(
            &mut tx,
            &run.id,
            &run.job_id,
            &run.status,
            run.finished_at,
            &run.result_text,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn recover_jobs(&self, now: i64) -> Result<()> {
        loop {
            let mut tx = self.begin_write().await?;
            let runs: Vec<(String, String)> = sqlx::query_as(
                "SELECT id,job_id FROM operation_job_runs WHERE status='running' ORDER BY started_at,id LIMIT 32",
            )
            .fetch_all(&mut **tx)
            .await?;
            for (id, job) in &runs {
                self.store_job_outcome(
                    &mut tx,
                    id,
                    job,
                    "interrupted",
                    now,
                    "服务进程结束，等待下一次调度",
                )
                .await?;
            }
            tx.commit().await?;
            if runs.len() < 32 {
                return Ok(());
            }
        }
    }

    async fn store_job_outcome(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        run_id: &str,
        job_id: &str,
        status: &str,
        finished_at: i64,
        result_text: &str,
    ) -> Result<()> {
        let changed = sqlx::query(&self.sql(
            "UPDATE operation_job_runs SET finished_at=?,status=?,result_text=? WHERE id=? AND job_id=? AND status='running'",
        ))
        .bind(finished_at)
        .bind(status)
        .bind(result_text)
        .bind(run_id)
        .bind(job_id)
        .execute(&mut **tx)
        .await?;
        if changed.rows_affected() == 1 {
            self.queue_job_event(tx, run_id, job_id, status, finished_at)
                .await?;
        }
        Ok(())
    }

    pub async fn job_runs(&self, limit: i64) -> Result<Vec<JobRun>> {
        Ok(sqlx::query_as(
            &self.sql("SELECT * FROM operation_job_runs ORDER BY started_at DESC,id DESC LIMIT ?"),
        )
        .bind(limit)
        .fetch_all(self.read_pool())
        .await?)
    }
}
