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
        sqlx::query(&self.sql("UPDATE operation_job_runs SET finished_at=?,status=?,result_text=? WHERE id=? AND status='running'"))
            .bind(run.finished_at).bind(&run.status).bind(&run.result_text).bind(&run.id).execute(&mut *self.traffic_connection().await?).await?;
        Ok(())
    }

    pub async fn recover_jobs(&self, now: i64) -> Result<()> {
        sqlx::query(&self.sql("UPDATE operation_job_runs SET finished_at=?,status='interrupted',result_text=? WHERE status='running'"))
            .bind(now).bind("服务进程结束，等待下一次调度").execute(&mut *self.write_connection().await?).await?;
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
