//! 流量时间桶、审计记录和任务运行的持久化接口。

use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

mod attribution;
mod audit;
mod collection;
mod direct;
mod jobs;
mod journal;
mod native;
mod report;
mod retention;
pub use attribution::AttributedSample;
pub(crate) use attribution::FLOW_ATTRIBUTION_SCHEMA;
pub use direct::{DirectReportGrant, DirectTransfer, flow_buckets};
pub(crate) use direct::{
    FLOW_DIRECT_PROVIDER_AUDIT_SCHEMA, FLOW_DIRECT_PROVIDER_REPLAY_SCHEMA,
    FLOW_DIRECT_REPORT_SCHEMA,
};
pub use jobs::{JobRun, JobRunFilter, JobRunPage, OperationJob};
pub(crate) use journal::FLOW_JOURNAL_SCHEMA;
use native::native_traffic_transaction;
pub use report::{ReportDimension, ReportFilter, ReportOrder, ReportPosition, ReportRow};

pub(crate) const HISTORY_SCHEMA: &str = r#"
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
    action VARCHAR(64) NOT NULL, reason VARCHAR(48) NOT NULL, generation VARCHAR(36) NOT NULL,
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

/// 双向流量增量，`up` 和 `down` 为字节数，数据报字段为包数
#[derive(Default, Clone, Copy, Deserialize, Serialize)]
pub struct Sample {
    pub up: i64,
    pub down: i64,
    pub datagrams_up: i64,
    pub datagrams_down: i64,
}

impl Sample {
    /// 两方向的字节和数据报增量均为零时返回真
    pub fn is_empty(self) -> bool {
        self.up == 0 && self.down == 0 && self.datagrams_up == 0 && self.datagrams_down == 0
    }

    /// 以饱和加法合并计数，防止长期累计溢出
    pub fn add(&mut self, rhs: Self) {
        self.up = self.up.saturating_add(rhs.up);
        self.down = self.down.saturating_add(rhs.down);
        self.datagrams_up = self.datagrams_up.saturating_add(rhs.datagrams_up);
        self.datagrams_down = self.datagrams_down.saturating_add(rhs.datagrams_down);
    }
}

/// 账号、映射路径和对应流量增量
pub type TrafficSample = (String, String, Sample);

/// 以批次编号去重的流量写入，携带目标时间桶与归属明细
pub struct FlowBatch {
    pub id: Uuid,
    pub at: i64,
    pub buckets: [(&'static str, i64); 4],
    pub data: Vec<TrafficSample>,
    pub attributed: Vec<AttributedSample>,
}

/// 保留在运维历史中的审计事件，包含归属、来源和操作结果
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
