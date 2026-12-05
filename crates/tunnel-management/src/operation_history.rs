//! 流量与审计后台写入，任务通过固定处理器执行。

mod api;
pub(crate) use api::keyword_codes;
mod configuration;
pub(super) mod device_logs;
mod journal;

use anyhow::{Context, Result, ensure};
use chrono::DateTime;
use chrono_tz::Tz;
use croner::{
    Cron,
    parser::{CronParser, Seconds, Year},
};
use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};
use tokio::time::{MissedTickBehavior, interval};
use tunnel_session::{State, history::now_ms};
use tunnel_storage::history::{FlowBatch, JobRun, OperationJob};
use uuid::Uuid;

pub(super) use api::routes;
pub use journal::Journal;

const REPORT_ZONE: &str = "Asia/Shanghai";
const FLOW_BATCHES_PER_RUN: usize = 16;
const DEFINITIONS: [(&str, &str); 2] = [("collect", "0 */1 * * * ?"), ("retention", "0 0 1 * * ?")];

fn parse_schedule(expression: &str, timezone: &str) -> Result<(Cron, Tz)> {
    ensure!(
        expression.len() <= 140 && timezone.len() <= 64,
        "表达式或时区过长"
    );
    let fields: Vec<_> = expression.split_ascii_whitespace().collect();
    ensure!(matches!(fields.len(), 6 | 7), "Quartz 需要 6 或 7 个字段");
    ensure!(
        (fields[3] == "?") ^ (fields[5] == "?"),
        "日期和星期必须有且仅有一个字段为问号"
    );
    let schedule = CronParser::builder()
        .seconds(Seconds::Required)
        .year(Year::Optional)
        .alternative_weekdays(true)
        .sloppy_ranges(true)
        .build()
        .parse(expression)?;
    let zone = timezone
        .parse::<Tz>()
        .map_err(|_| anyhow::anyhow!("时区名称无效"))?;
    Ok((schedule, zone))
}

fn next_times(expression: &str, timezone: &str, after: i64, count: usize) -> Result<Vec<i64>> {
    let (schedule, zone) = parse_schedule(expression, timezone)?;
    let mut time = DateTime::from_timestamp_millis(after)
        .context("调度时间超出范围")?
        .with_timezone(&zone);
    let mut next = Vec::with_capacity(count);
    for _ in 0..count {
        match schedule.find_next_occurrence(&time, false) {
            Ok(value) => {
                time = value;
                next.push(time.timestamp_millis());
            }
            Err(_) => break,
        }
    }
    Ok(next)
}

fn next_due(expression: &str, zone: &str, after: i64) -> Result<i64> {
    Ok(next_times(expression, zone, after, 1)?
        .into_iter()
        .next()
        .unwrap_or(0))
}

/// 在启动期恢复任务及未确认的流量批次，配置了流量日志时返回共享句柄
pub async fn initialize(
    state: &State,
    path: Option<PathBuf>,
    batch_devices: u16,
) -> Result<Option<Arc<Journal>>> {
    state.db.initialize_flow_retention().await?;
    state
        .history
        .retention_pending
        .store(state.db.history_cleanup_pending().await?, Relaxed);
    state
        .history
        .flow
        .lock()
        .await
        .set_batch_devices(batch_devices);
    let journal = if let Some(path) = path {
        let (journal, recovered) = Journal::open(path, &state.db).await?;
        if let Some(batch) = recovered {
            tracing::info!(batch = %batch.id, "重放未确认的流量统计批次");
            save_flow(state, Some(&journal), batch).await?;
        }
        Some(journal)
    } else {
        None
    };
    let now = now_ms();
    state.db.recover_jobs(now).await?;
    for (id, cron) in DEFINITIONS {
        state
            .db
            .seed_job(&OperationJob {
                id: id.into(),
                cron: cron.into(),
                timezone: REPORT_ZONE.into(),
                enabled: 1,
                next_at: next_due(cron, REPORT_ZONE, now)?,
                revision: 1,
            })
            .await?;
    }
    Ok(journal)
}

/// 每秒刷新审计并调度到期任务，失败保留在日志中，循环由调用方终止
pub async fn run(state: Arc<State>, journal: Option<Arc<Journal>>) {
    let mut timer = interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        if let Err(error) = flush_audit(&state).await {
            tracing::warn!(runtime_event = "history.unavailable", %error, "审计数据库暂时不可写");
        }
        let dropped = state
            .history
            .audit_dropped
            .swap(0, std::sync::atomic::Ordering::Relaxed);
        if dropped != 0 {
            tracing::warn!(
                runtime_event = "history.full",
                dropped,
                "审计队列达到容量上限"
            );
        }
        if let Err(error) = run_due(&state, journal.as_ref()).await {
            tracing::warn!(runtime_event = "jobs.schedule_failed", %error, "无法调度后台任务");
        }
    }
}

/// 主动提交剩余审计和流量，失败写入日志供停机诊断
pub async fn flush(state: &State, journal: Option<&Arc<Journal>>) {
    let (audit, flow) = tokio::join!(flush_audit(state), collect(state, journal));
    match audit.and(flow) {
        Ok(true) => tracing::warn!("关机时设备采样未扫描完本轮窗口"),
        Ok(false) => (),
        Err(error) => tracing::warn!(%error, "关机时历史数据写入失败"),
    }
}

async fn flush_audit(state: &State) -> Result<()> {
    let mut pending = state.history.pending_audit.lock().await;
    if pending.is_empty() {
        *pending = state.history.take_audit();
    }
    if !pending.is_empty() {
        state.db.save_audit(&pending).await?;
        pending.clear();
    }
    Ok(())
}

async fn collect(state: &State, journal: Option<&Arc<Journal>>) -> Result<bool> {
    let mut flow = state.history.flow.lock().await;
    if state.history.flow_scan_started_at_ms.load(Relaxed) == 0 {
        state
            .history
            .flow_scan_started_at_ms
            .store(now_ms(), Relaxed);
    }
    if let Some(batch) = flow.pending.clone() {
        save_flow(state, journal, batch).await?;
        flow.pending = None;
    }
    flow.begin(&state.history).await;
    for _ in 0..FLOW_BATCHES_PER_RUN {
        if !flow.has_more() {
            break;
        }
        flow.stage_next(&state.history).await?;
        if let Some(batch) = flow.pending.clone() {
            save_flow(state, journal, batch).await?;
            flow.pending = None;
        }
    }
    let remaining = flow.has_more();
    if !remaining {
        state
            .history
            .flow_scan_completed_at_ms
            .store(now_ms(), Relaxed);
        state.history.flow_scan_started_at_ms.store(0, Relaxed);
    }
    Ok(remaining)
}

async fn save_flow(
    state: &State,
    journal: Option<&Arc<Journal>>,
    batch: Arc<FlowBatch>,
) -> Result<()> {
    state.history.flow_pending_at_ms.store(batch.at, Relaxed);
    if let Some(journal) = journal {
        journal.persist(batch.clone()).await?;
        state
            .db
            .save_journaled_flow(journal.source(), &batch)
            .await?;
        journal.acknowledge(batch.id).await?;
    } else {
        state.db.save_flow_batch(&batch).await?;
    }
    state.history.flow_pending_at_ms.store(0, Relaxed);
    Ok(())
}

async fn run_due(state: &State, journal: Option<&Arc<Journal>>) -> Result<()> {
    let Ok(_guard) = state.history.jobs.try_lock() else {
        return Ok(());
    };
    let now = now_ms();
    let jobs = state.db.jobs().await?;
    let cleanup_enabled = jobs
        .iter()
        .any(|job| job.id == "retention" && job.enabled == 1);
    for job in jobs
        .into_iter()
        .filter(|job| job.enabled == 1 && job.next_at > 0 && job.next_at <= now)
    {
        // 停机期间错过的时间点合并执行一次，下一次从当前时刻计算。
        let next = next_due(&job.cron, &job.timezone, now)?;
        execute(state, &job, Some(next), journal).await?;
    }
    if cleanup_enabled && state.history.retention_pending.load(Relaxed) {
        let cleanup = state.db.continue_history_cleanup().await?;
        state
            .history
            .retention_pending
            .store(cleanup.pending, Relaxed);
    }
    Ok(())
}

async fn execute(
    state: &State,
    job: &OperationJob,
    next: Option<i64>,
    journal: Option<&Arc<Journal>>,
) -> Result<Option<JobRun>> {
    let now = now_ms();
    let id = Uuid::new_v4().to_string();
    let mut run = JobRun {
        id,
        job_id: job.id.clone(),
        trigger_type: if next.is_some() {
            "scheduled"
        } else {
            "manual"
        }
        .into(),
        scheduled_at: if next.is_some() { job.next_at } else { now },
        started_at: now,
        finished_at: 0,
        status: "running".into(),
        result_text: String::new(),
    };
    if !state.db.start_job(job, &run, next).await? {
        return Ok(None);
    }
    let result = match job.id.as_str() {
        "collect" => collect(state, journal).await.map(|remaining| {
            if remaining {
                "本轮已提交部分批次，下次任务继续采样".to_owned()
            } else {
                "流量统计已提交".to_owned()
            }
        }),
        "retention" => {
            state.history.retention_pending.store(true, Relaxed);
            state.db.clean_history(now).await.map(|cleanup| {
                state
                    .history
                    .retention_pending
                    .store(cleanup.pending, Relaxed);
                if cleanup.pending {
                    format!(
                        "已清理 {} 条历史记录，剩余记录继续分批处理",
                        cleanup.removed
                    )
                } else {
                    format!("已清理 {} 条历史记录", cleanup.removed)
                }
            })
        }
        _ => Err(anyhow::anyhow!("任务处理器不存在")),
    };
    run.finished_at = now_ms();
    match result {
        Ok(text) => {
            run.status = "success".into();
            run.result_text = text;
        }
        Err(error) => {
            tracing::warn!(runtime_event = "jobs.failed", job_id = %job.id, %error, "后台任务失败");
            run.status = "failed".into();
            run.result_text = "任务执行失败，请检查服务日志".into();
        }
    }
    state.db.finish_job(&run).await?;
    Ok(Some(run))
}
