//! 将待提交的流量批次保存在业务数据库，并在确认入账后清除

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tunnel_storage::{
    Database,
    history::{AttributedSample, FlowBatch, TrafficSample, flow_buckets},
};
use uuid::Uuid;

const NAMESPACE: &str = "flow-journal";
const PENDING: &str = "pending";
const MAX_BATCH: usize = 16 * 1024 * 1024;

#[derive(Serialize)]
struct BatchRef<'a> {
    id: Uuid,
    at: i64,
    data: &'a [TrafficSample],
    attributed: &'a [AttributedSample],
}

#[derive(Deserialize)]
struct Batch {
    id: Uuid,
    at: i64,
    data: Vec<TrafficSample>,
    attributed: Vec<AttributedSample>,
}

/// 在开始采样前重放已经持久化但尚未确认的批次
pub(super) async fn recover(db: &Database) -> Result<Option<Arc<FlowBatch>>> {
    db.runtime_value(NAMESPACE, PENDING)
        .await?
        .map(|payload| decode(&payload).map(Arc::new))
        .transpose()
}

/// 采集锁覆盖持久化、入账和确认。批次摘要由历史写事务原子登记
pub(super) async fn save(db: &Database, batch: &FlowBatch) -> Result<()> {
    let payload = serde_json::to_vec(&BatchRef {
        id: batch.id,
        at: batch.at,
        data: &batch.data,
        attributed: &batch.attributed,
    })?;
    ensure!(payload.len() <= MAX_BATCH, "统计日志批次超过大小上限");
    if !db
        .compare_runtime_value(NAMESPACE, PENDING, None, Some(&payload))
        .await?
    {
        let existing = db.runtime_value(NAMESPACE, PENDING).await?;
        ensure!(
            existing.as_deref() == Some(payload.as_slice()),
            "待确认统计批次与当前采样不一致"
        );
    }
    // 重启时可能已经入账，复用相同批次 ID 和内容可避免重复累计。
    db.save_flow_batch(batch).await?;
    ensure!(
        db.compare_runtime_value(NAMESPACE, PENDING, Some(&payload), None)
            .await?,
        "待确认统计批次已变更"
    );
    Ok(())
}

fn decode(payload: &[u8]) -> Result<FlowBatch> {
    ensure!(payload.len() <= MAX_BATCH, "统计日志批次超过大小上限");
    let batch: Batch = serde_json::from_slice(payload).context("解析待确认流量批次")?;
    ensure!(
        !batch.id.is_nil() && (!batch.data.is_empty() || !batch.attributed.is_empty()),
        "统计批次内容无效"
    );
    Ok(FlowBatch {
        id: batch.id,
        at: batch.at,
        buckets: flow_buckets(batch.at)?,
        data: batch.data,
        attributed: batch.attributed,
    })
}
