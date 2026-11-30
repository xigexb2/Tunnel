//! 流量时间桶、审计记录和任务运行的持久化接口。

use crate::{Backend, Database};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{Any, Execute, FromRow, QueryBuilder};
use uuid::Uuid;

mod attribution;
mod direct;
mod jobs;
mod journal;
mod report;
mod retention;
pub use attribution::AttributedSample;
pub(crate) use attribution::FLOW_ATTRIBUTION_SCHEMA;
pub use direct::{DirectReportGrant, DirectTransfer, flow_buckets};
pub(crate) use direct::{
    FLOW_DIRECT_PROVIDER_AUDIT_SCHEMA, FLOW_DIRECT_PROVIDER_REPLAY_SCHEMA,
    FLOW_DIRECT_REPORT_SCHEMA,
};
pub use jobs::{JobRun, OperationJob};
pub(crate) use journal::FLOW_JOURNAL_SCHEMA;
pub use report::{ReportDimension, ReportFilter, ReportOrder, ReportPosition, ReportRow};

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

#[derive(Default, Clone, Copy, Deserialize, Serialize)]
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
    pub attributed: Vec<AttributedSample>,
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

impl Database {
    pub async fn save_flow_batch(&self, batch: &FlowBatch) -> Result<()> {
        self.save_collected_flow(batch, None).await
    }

    pub async fn save_journaled_flow(&self, source: Uuid, batch: &FlowBatch) -> Result<()> {
        self.save_collected_flow(batch, Some(source)).await
    }

    async fn save_collected_flow(&self, batch: &FlowBatch, source: Option<Uuid>) -> Result<()> {
        if batch.data.is_empty() && batch.attributed.is_empty() {
            return Ok(());
        }
        ensure!(
            batch
                .data
                .iter()
                .map(|row| row.2)
                .chain(batch.attributed.iter().map(|row| row.3))
                .all(|sample| [
                    sample.up,
                    sample.down,
                    sample.datagrams_up,
                    sample.datagrams_down
                ]
                .into_iter()
                .all(|value| value >= 0)),
            "流量批次包含负计数"
        );
        let mut tx = self.begin_traffic_write().await?;
        let id = batch.id.to_string();
        if !self.claim_flow_digest(&mut tx, batch, source).await? {
            tx.commit().await?;
            return Ok(());
        }
        let clause = match self.backend {
            Backend::Mysql => "INSERT IGNORE INTO flow_batches(id,sampled_at) VALUES(?,?)",
            _ => "INSERT INTO flow_batches(id,sampled_at) VALUES(?,?) ON CONFLICT(id) DO NOTHING",
        };
        let claimed = sqlx::query(&self.sql(clause))
            .bind(&id)
            .bind(batch.at)
            .execute(&mut **tx)
            .await?;
        if claimed.rows_affected() == 0 {
            tx.commit().await?;
            return Ok(());
        }
        // 兼容旧日志已确认的最后一个批次。摘要、时间桶及水位同事务提交。
        if let Some(source) = source
            && !self.advance_flow_journal(&mut tx, source, &id).await?
        {
            tx.commit().await?;
            return Ok(());
        }
        let cutoffs = self.flow_retention(&mut tx).await?;
        let buckets = cutoffs.retained(&batch.buckets);
        let suffix = self.add_flow_suffix("flow_history", "period,owner,device,bucket");
        // 每批控制在 SQLite 的保守参数上限内，水位和各时间桶在同一事务提交。
        for chunk in batch.data.chunks(30).filter(|_| !buckets.is_empty()) {
            let mut query = QueryBuilder::<Any>::new(
                "INSERT INTO flow_history(period,owner,device,bucket,bytes_up,bytes_down,datagrams_up,datagrams_down) ",
            );
            query.push_values(
                chunk
                    .iter()
                    .flat_map(|row| buckets.iter().map(move |bucket| (row, bucket))),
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
            query.push(&suffix);
            let adapted = self.adapt_sql(query.sql()).into_owned();
            let arguments = query
                .build()
                .take_arguments()
                .map_err(sqlx::Error::Encode)?
                .context("缺少批量写入参数")?;
            sqlx::query_with(&adapted, arguments)
                .execute(&mut **tx)
                .await?;
        }
        self.save_attributed_flow(&mut tx, batch, &buckets).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn device_owner(&self, device: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar(&self.sql("SELECT owner FROM device_owners WHERE device=?"))
                .bind(device)
                .fetch_optional(self.read_pool())
                .await?,
        )
    }

    pub async fn save_audit(&self, events: &[AuditRow]) -> Result<()> {
        let mut tx = self.begin_traffic_write().await?;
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
                .execute(&mut **tx)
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
            .fetch_all(self.read_pool())
            .await?)
    }
}
