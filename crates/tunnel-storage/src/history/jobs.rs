//! 调度配置、任务领取与执行记录。

use crate::{
    Backend, Database,
    notifications::native::{native_rows, text},
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::Result;
use serde::Serialize;

#[derive(Serialize)]
pub struct OperationJob {
    pub id: String,
    pub cron: String,
    pub timezone: String,
    pub enabled: i64,
    pub next_at: i64,
    pub revision: i64,
}

#[derive(Serialize)]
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

native_rows!(OperationJob {
    id: text,
    cron: text,
    timezone: text,
    enabled: integer,
    next_at: integer,
    revision: integer,
});
native_rows!(JobRun {
    id: text,
    job_id: text,
    trigger_type: text,
    scheduled_at: integer,
    started_at: integer,
    finished_at: integer,
    status: text,
    result_text: text,
});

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
        let statement = self.sql(sql);
        native_write!(self, Lane::Management, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&job.id)
                .bind(&job.cron)
                .bind(&job.timezone)
                .bind(job.enabled)
                .bind(job.next_at)
                .bind(job.revision)
                .execute(connection)
                .await?;
            Ok(())
        })
    }

    pub async fn jobs(&self) -> Result<Vec<OperationJob>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as("SELECT * FROM operation_jobs ORDER BY id")
                .fetch_all(pool)
                .await?
        }))
    }

    pub async fn job(&self, id: &str) -> Result<Option<OperationJob>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(
                self.sql("SELECT * FROM operation_jobs WHERE id=?"),
            ))
            .bind(id)
            .fetch_optional(pool)
            .await?
        }))
    }

    pub async fn update_job(&self, job: &OperationJob) -> Result<bool> {
        let statement = self.sql("UPDATE operation_jobs SET cron=?,timezone=?,enabled=?,next_at=?,revision=revision+1 WHERE id=? AND revision=?");
        native_write!(self, Lane::Management, connection, {
            let changed = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&job.cron)
                .bind(&job.timezone)
                .bind(job.enabled)
                .bind(job.next_at)
                .bind(&job.id)
                .bind(job.revision)
                .execute(connection)
                .await?
                .rows_affected();
            Ok(changed > 0)
        })
    }

    pub async fn start_job(
        &self,
        job: &OperationJob,
        run: &JobRun,
        next: Option<i64>,
    ) -> Result<bool> {
        let mut tx = self.begin_native_traffic_write().await?;
        native_transaction!(&mut tx, connection, {
            if let Some(next) = next {
                let changed = sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE operation_jobs SET next_at=? WHERE id=? AND enabled=1 AND revision=? AND next_at=?")))
                    .bind(next).bind(&job.id).bind(job.revision).bind(job.next_at)
                    .execute(&mut *connection).await?.rows_affected();
                if changed == 0 {
                    return Ok(false);
                }
            }
            sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO operation_job_runs(id,job_id,trigger_type,scheduled_at,started_at,finished_at,status,result_text) VALUES(?,?,?,?,?,?,?,?)")))
                .bind(&run.id).bind(&run.job_id).bind(&run.trigger_type).bind(run.scheduled_at).bind(run.started_at)
                .bind(run.finished_at).bind(&run.status).bind(&run.result_text).execute(connection).await?;
        });
        tx.commit().await?;
        Ok(true)
    }

    pub async fn finish_job(&self, run: &JobRun) -> Result<()> {
        let mut tx = self.begin_native_traffic_write().await?;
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
            let mut tx = self.begin_native_write().await?;
            let runs: Vec<(String, String)> = native_transaction!(&mut tx, connection, {
                sqlx::query("SELECT id,job_id FROM operation_job_runs WHERE status='running' ORDER BY started_at,id LIMIT 32")
                    .try_map(|row| Ok((text(&row, "id")?, text(&row, "job_id")?)))
                    .fetch_all(connection)
                    .await?
            });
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
        tx: &mut NativeTransaction,
        run_id: &str,
        job_id: &str,
        status: &str,
        finished_at: i64,
        result_text: &str,
    ) -> Result<()> {
        let changed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE operation_job_runs SET finished_at=?,status=?,result_text=? WHERE id=? AND job_id=? AND status='running'",
            )))
            .bind(finished_at)
            .bind(status)
            .bind(result_text)
            .bind(run_id)
            .bind(job_id)
            .execute(connection)
            .await?.rows_affected()
        });
        if changed == 1 {
            self.queue_job_event(tx, run_id, job_id, status, finished_at)
                .await?;
        }
        Ok(())
    }

    pub async fn job_runs(&self, limit: i64) -> Result<Vec<JobRun>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM operation_job_runs ORDER BY started_at DESC,id DESC LIMIT ?",
            )))
            .bind(limit)
            .fetch_all(pool)
            .await?
        }))
    }
}
