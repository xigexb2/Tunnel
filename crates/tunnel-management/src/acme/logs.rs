//! 每个订单以任务租约关联一次开始和一次结束记录。日志写入失败不影响证书发布。

use super::IssueError;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::timeout;
use tunnel_pki::now;
use tunnel_session::State;
use tunnel_storage::{DomainAcmeJob, DomainAcmeLog};

pub(super) type Diagnostics = Arc<Mutex<DomainAcmeLog>>;

pub(super) async fn start(state: &State, job: &DomainAcmeJob, issuer: &str) -> Diagnostics {
    let log = DomainAcmeLog {
        started_at: job.policy.last_attempt_at.unwrap_or_else(now),
        finished_at: None,
        provider: job.policy.provider.as_str().into(),
        issuer: issuer.into(),
        domain_count: 1 + job.policy.options.additional_domains.len() as i64,
        key_algorithm: job.policy.options.key_algorithm.clone(),
        status: "running".into(),
        stage: "prepare".into(),
        cleanup: "not_needed".into(),
        reason: None,
        next_attempt_at: None,
    };
    save(state, job, &log).await;
    Arc::new(Mutex::new(log))
}

/// 只在同步作用域内提取快照。子进程超时退出时，未完成的清理不能记为成功。
pub(super) async fn finish(
    state: &State,
    job: &DomainAcmeJob,
    diagnostics: Diagnostics,
    accepted: Option<bool>,
    error: Option<IssueError>,
    next: i64,
) {
    let mut log = diagnostics
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    log.finished_at = Some(now().max(log.started_at));
    if log.cleanup == "pending" {
        log.cleanup = "unconfirmed".into();
    }
    if error.is_none() {
        log.stage = "publish".into();
    }
    match accepted {
        Some(true) => {
            log.next_attempt_at = (next != i64::MAX).then_some(next);
            if let Some(error) = error {
                log.status = "failed".into();
                log.reason.get_or_insert_with(|| error.as_str().into());
            } else {
                log.stage = "complete".into();
                log.status = "issued".into();
                if !matches!(log.cleanup.as_str(), "failed" | "unconfirmed") {
                    log.reason = None;
                }
            }
        }
        Some(false) => log.status = "superseded".into(),
        None => {
            // 任务提交失败时数据库未接受新的重试时间，不能假设调度已经生效。
            log.status = "failed".into();
            log.reason
                .get_or_insert_with(|| error.unwrap_or(IssueError::Unavailable).as_str().into());
        }
    }
    save(state, job, &log).await;
}

async fn save(state: &State, job: &DomainAcmeJob, log: &DomainAcmeLog) {
    let persist = state.db.save_domain_acme_log(job, log);
    if !matches!(timeout(Duration::from_secs(2), persist).await, Ok(Ok(()))) {
        tracing::warn!(runtime_event = "acme.step", domain = %job.host, "ACME 签发日志保存失败");
    }
}
