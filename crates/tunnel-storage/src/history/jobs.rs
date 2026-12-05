//! 调度配置、任务领取与执行记录。

use crate::{
    Backend, Database,
    notifications::native::{native_rows, text},
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::Result;
use serde::Serialize;

/// 运维定时任务的持久调度定义和乐观锁修订
#[derive(Serialize)]
pub struct OperationJob {
    pub id: String,
    pub cron: String,
    pub timezone: String,
    pub enabled: i64,
    pub next_at: i64,
    pub revision: i64,
}

/// 一次作业触发与完成状态，按固定运行编号关联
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

/// 借用作业历史列表的过滤和分页参数
pub struct JobRunFilter<'a> {
    pub job_id: Option<&'a str>,
    pub trigger_type: Option<&'a str>,
    pub status: Option<&'a str>,
    pub keyword: Option<&'a str>,
    pub keyword_codes: &'a [&'a str],
}

/// 作业运行历史页和当前过滤条件下的总数
#[derive(Serialize)]
pub struct JobRunPage {
    pub items: Vec<JobRun>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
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
    /// 按内置作业编号补齐缺少的调度定义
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

    /// 读取持久化的运维作业调度定义
    pub async fn jobs(&self) -> Result<Vec<OperationJob>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as("SELECT * FROM operation_jobs ORDER BY id")
                .fetch_all(pool)
                .await?
        }))
    }

    /// 按编号读取一个运维作业，未登记时返回空值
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

    /// 按预期修订更新调度，修订不同或作业不存在时返回 `false`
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

    /// 原子登记一次执行，受作业编号、触发类别和计划时间的唯一约束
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

    /// 持久化作业终态并以同一事务登记对应事件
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

    /// 重新标记服务异常结束时遗留的运行中记录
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

    /// 按筛选条件读取作业运行历史和分页边界
    pub async fn job_runs(
        &self,
        filter: JobRunFilter<'_>,
        page: i64,
        page_size: i64,
    ) -> Result<JobRunPage> {
        let mut predicate = String::from(" FROM operation_job_runs WHERE 1=1");
        let mut values = Vec::new();
        for (field, value) in [
            ("job_id", filter.job_id),
            ("trigger_type", filter.trigger_type),
            ("status", filter.status),
        ] {
            if let Some(value) = value {
                predicate.push_str(&format!(" AND {field}=?"));
                values.push(value);
            }
        }
        let pattern = filter.keyword.map(crate::repository::keyword_pattern);
        if let Some(pattern) = pattern.as_deref() {
            predicate.push_str(" AND (");
            for (index, field) in ["id", "job_id", "trigger_type", "status", "result_text"]
                .iter()
                .enumerate()
            {
                if index != 0 {
                    predicate.push_str(" OR ");
                }
                predicate.push_str(&format!("LOWER({field}) LIKE ? ESCAPE '!'"));
                values.push(pattern);
            }
            if !filter.keyword_codes.is_empty() {
                let parameters = vec!["?"; filter.keyword_codes.len()].join(",");
                for field in ["job_id", "trigger_type", "status"] {
                    predicate.push_str(&format!(" OR {field} IN ({parameters})"));
                    values.extend_from_slice(filter.keyword_codes);
                }
            }
            predicate.push(')');
        }
        let count_type = if matches!(self.backend, Backend::Mysql) {
            "SIGNED"
        } else {
            "BIGINT"
        };
        let count = format!("SELECT CAST(COUNT(*) AS {count_type}){predicate}");
        let rows = format!("SELECT *{predicate} ORDER BY started_at DESC,id DESC LIMIT ? OFFSET ?");
        let count = self.adapt_sql(&count);
        let rows = self.adapt_sql(&rows);
        let (total, items) = native_read!(self, pool, {
            let mut count = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*count));
            let mut rows = sqlx::query_as(sqlx::AssertSqlSafe(&*rows));
            for value in values {
                count = count.bind(value);
                rows = rows.bind(value);
            }
            tokio::try_join!(
                count.fetch_one(pool),
                rows.bind(page_size)
                    .bind((page - 1) * page_size)
                    .fetch_all(pool),
            )?
        });
        Ok(JobRunPage {
            items,
            total,
            page,
            page_size,
        })
    }
}
