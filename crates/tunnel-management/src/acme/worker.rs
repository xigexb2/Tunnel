//! 从数据库领取到期任务，限制签发并发和重试频率。

use super::{Credentials, IssueError, IssueRequest, Issuer};
use crate::public_ingress::prepare_certificate;
use axum::http::StatusCode;
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};
use tunnel_pki::now;
use tunnel_session::State;
use tunnel_storage::{
    DomainAcmeJob, DomainAcmeOutcome, DomainCertificate, DomainCertificateMaterial,
};

const WORKER_SLOTS: usize = 2;
const LEASE_SECS: i64 = 10 * 60;
const ISSUE_TIMEOUT: Duration = Duration::from_secs(8 * 60);
const RETRY_SECS: i64 = 5 * 60;
const MAX_RETRY_SECS: i64 = 6 * 60 * 60;
pub(super) const RENEW_BEFORE_SECS: i64 = 30 * 24 * 60 * 60;

/// 在当前服务代次处理签发，停止时释放本进程的任务和子进程。
pub async fn run(state: Arc<State>, issuer: Arc<dyn Issuer>, mut stop: watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    let mut jobs = JoinSet::new();
    let mut poll = interval(Duration::from_secs(5));
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { break; }
            }
            completed = jobs.join_next(), if !jobs.is_empty() => {
                if completed.is_some_and(|result| result.is_err()) {
                    tracing::warn!("DNS-01 签发任务提前结束，数据库租约到期后可重新调度");
                }
            }
            _ = poll.tick(), if jobs.len() < WORKER_SLOTS => {
                match state.db.claim_domain_acme_job(now(), LEASE_SECS).await {
                    Ok(Some(job)) => { jobs.spawn(process(state.clone(), issuer.clone(), job)); }
                    Ok(None) => {}
                    Err(_) => tracing::warn!("DNS-01 签发任务领取失败"),
                }
            }
        }
    }
    jobs.shutdown().await;
}

async fn process(state: Arc<State>, issuer: Arc<dyn Issuer>, job: DomainAcmeJob) {
    let result = timeout(ISSUE_TIMEOUT, issue(&state, issuer.as_ref(), &job))
        .await
        .unwrap_or(Err(IssueError::Timeout));
    let _guard = state.mapping_gate.write().await;
    let stamp = now();
    let jitter = i64::from(tunnel_pki::fingerprint(job.host.as_bytes()).as_bytes()[0]) % 60;
    let (next, outcome) = match &result {
        Ok((certificate, material)) => (
            next_renewal(stamp, certificate.expires_at, jitter),
            DomainAcmeOutcome::Issued(certificate, material),
        ),
        Err(error) => {
            let failures = job.policy.failure_count.clamp(0, 7) as u32;
            let delay = (RETRY_SECS * (1 << failures)).min(MAX_RETRY_SECS) + jitter;
            (
                stamp.saturating_add(delay),
                DomainAcmeOutcome::Failed(*error),
            )
        }
    };
    match state
        .db
        .finish_domain_acme_job(&job, stamp, next, outcome)
        .await
    {
        Ok(true) => match result {
            Ok(_) => {
                state.domain_certificates_changed.send_replace(());
                state.history.operation(
                    &job.owner,
                    &job.host,
                    "renew",
                    "public_domain_certificate",
                );
                tracing::info!(domain = %job.host, "域名证书 DNS-01 签发成功");
            }
            Err(error) => {
                tracing::warn!(domain = %job.host, code = error.as_str(), "域名证书 DNS-01 签发待重试")
            }
        },
        Ok(false) => tracing::debug!(domain = %job.host, "签发结果已失效"),
        Err(_) => tracing::warn!(domain = %job.host, "DNS-01 签发结果保存失败"),
    }
}

async fn issue(
    state: &State,
    issuer: &dyn Issuer,
    job: &DomainAcmeJob,
) -> Result<(DomainCertificate, DomainCertificateMaterial), IssueError> {
    let cipher = state
        .domain_key_cipher
        .as_ref()
        .ok_or(IssueError::Unavailable)?;
    let credentials = {
        let plaintext = cipher
            .open_domain_acme_credentials(
                &job.owner,
                &job.host,
                job.policy.provider,
                &job.sealed_credentials,
            )
            .map_err(|_| IssueError::Credential)?;
        serde_json::from_str::<Credentials>(&plaintext).map_err(|_| IssueError::Credential)?
    };
    if !credentials.valid_for(job.policy.provider) {
        return Err(IssueError::Credential);
    }
    let result = issuer
        .issue(IssueRequest {
            host: job.host.clone(),
            email: job.policy.email.clone(),
            provider: job.policy.provider,
            credentials,
        })
        .await?;
    let (certificate, material) =
        prepare_certificate(cipher.clone(), job.owner.clone(), job.host.clone(), result)
            .await
            .map_err(|error| match error.0 {
                StatusCode::TOO_MANY_REQUESTS => IssueError::Unavailable,
                _ => IssueError::Certificate,
            })?;
    if certificate.expires_at <= now().saturating_add(RETRY_SECS) {
        return Err(IssueError::Certificate);
    }
    Ok((certificate, material))
}

fn next_renewal(stamp: i64, expires_at: i64, jitter: i64) -> i64 {
    let lead = (expires_at.saturating_sub(stamp) / 3).min(RENEW_BEFORE_SECS);
    expires_at
        .saturating_sub(lead)
        .saturating_add(jitter.min(lead / 2))
}
