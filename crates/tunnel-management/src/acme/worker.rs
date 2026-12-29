//! 从数据库领取到期任务，限制签发并发和重试频率。

use super::{
    AcmeEab, Credentials, IssueError, IssueRequest, IssuedCertificate, Issuer, certificate, global,
    logs,
    order::ValidatedOrder,
    secrets::{self, Secrets},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval, timeout_at},
};
use tunnel_pki::now;
use tunnel_session::State;
use tunnel_storage::{
    AcmeAuthority, DeviceKeyCipher, DomainAcmeJob, DomainAcmeOutcome, DomainAcmeProvider,
    DomainCertificate, DomainCertificateMaterial,
};

const WORKER_SLOTS: usize = 2;
const LEASE_SECS: i64 = 10 * 60;
pub(super) const ISSUE_TIMEOUT: Duration = Duration::from_secs(8 * 60);
pub(super) const RETRY_SECS: i64 = 5 * 60;
const MAX_RETRY_SECS: i64 = 6 * 60 * 60;

struct Prepared {
    members: Vec<(String, DomainCertificate, DomainCertificateMaterial)>,
    next: i64,
}

/// 在当前服务代次处理签发，停止时释放本进程的任务和子进程。
pub async fn run(state: Arc<State>, issuer: Arc<dyn Issuer>, mut stop: watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    let mut jobs = JoinSet::new();
    let mut prefer_certificate = true;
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
                    tracing::warn!(runtime_event = "acme.step", "ACME 签发任务提前结束，数据库租约到期后可重新调度");
                }
            }
            _ = poll.tick(), if jobs.len() < WORKER_SLOTS => {
                // 两类任务共享槽位，每次成功领取后优先检查另一队列，避免长期饥饿。
                for resource in [prefer_certificate, !prefer_certificate] {
                    if resource {
                        match state.db.claim_certificate_acme_job(now(), LEASE_SECS).await {
                            Ok(Some(job)) => {
                                jobs.spawn(certificate::process(state.clone(), issuer.clone(), job));
                                prefer_certificate = false;
                                break;
                            }
                            Ok(None) => {}
                            Err(_) => tracing::warn!(runtime_event = "acme.step", "独立证书签发任务领取失败"),
                        }
                    } else {
                        match state.db.claim_domain_acme_job(now(), LEASE_SECS).await {
                            Ok(Some(job)) => {
                                jobs.spawn(process(state.clone(), issuer.clone(), job));
                                prefer_certificate = true;
                                break;
                            }
                            Ok(None) => {}
                            Err(_) => tracing::warn!(runtime_event = "acme.step", "域名续签任务领取失败"),
                        }
                    }
                }
            }
        }
    }
    jobs.shutdown().await;
}

/// 失败计数不含当前尝试，首次申请不占重试次数。
pub(super) fn retry_at(stamp: i64, key: &str, failures: i64, max_retries: u8) -> i64 {
    if failures >= i64::from(max_retries) {
        return i64::MAX;
    }
    let jitter = i64::from(tunnel_pki::fingerprint(key.as_bytes()).as_bytes()[0]) % 60;
    let delay = (RETRY_SECS * (1 << failures.clamp(0, 7))).min(MAX_RETRY_SECS);
    stamp.saturating_add(delay + jitter)
}

async fn process(state: Arc<State>, issuer: Arc<dyn Issuer>, job: DomainAcmeJob) {
    tracing::info!(target: "tunnel_console::management", runtime_event = "acme.step", domain = %job.host, provider = job.policy.provider.as_str(), "开始执行域名证书续签");
    let deadline = Instant::now() + ISSUE_TIMEOUT;
    // 机构及绑定只解析一次，使日志与实际发出的订单使用同一份全局配置。
    let authority = match &job.policy.options.authority {
        Some(value) => Ok((value.clone(), None)),
        None => match timeout_at(deadline, global::resolve(&state)).await {
            Ok(result) => result.map_err(|_| IssueError::Credential),
            Err(_) => Err(IssueError::Timeout),
        },
    };
    let name = authority
        .as_ref()
        .map_or("unknown", |(value, _)| issuer.issuer_name(value));
    let diagnostics = logs::start(&state, &job, name).await;
    let result = match authority {
        Ok(binding) => timeout_at(
            deadline,
            issue(&state, issuer.as_ref(), &job, binding, &diagnostics),
        )
        .await
        .unwrap_or(Err(IssueError::Timeout)),
        Err(error) => Err(error),
    };
    let guard = state.mapping_gate.write().await;
    let stamp = now();
    let (next, outcome) = match &result {
        Ok(prepared) => (
            prepared.next.max(stamp.saturating_add(RETRY_SECS)),
            DomainAcmeOutcome::Issued(&prepared.members),
        ),
        Err(error) => (
            retry_at(
                stamp,
                &job.host,
                job.policy.failure_count,
                job.policy.options.max_retries,
            ),
            DomainAcmeOutcome::Failed(*error),
        ),
    };
    let saved = state
        .db
        .finish_domain_acme_job(&job, stamp, next, outcome)
        .await;
    match &saved {
        Ok(true) => match &result {
            Ok(prepared) => {
                state.domain_certificates_changed.send_replace(());
                for (host, _, _) in &prepared.members {
                    state
                        .history
                        .operation(&job.owner, host, "renew", "public_domain_certificate");
                }
                tracing::warn!(runtime_event = "acme.step", domain = %job.host, renewal_at = next, provider = job.policy.provider.as_str(), "域名证书 ACME 签发成功");
            }
            Err(error) if next == i64::MAX => {
                tracing::warn!(runtime_event = "acme.step", domain = %job.host, code = error.as_str(), "域名证书签发自动重试已结束，可手动重试")
            }
            Err(error) => {
                tracing::warn!(runtime_event = "acme.step", domain = %job.host, provider = job.policy.provider.as_str(), code = error.as_str(), next_attempt_at = next, "域名证书 ACME 签发待重试")
            }
        },
        Ok(false) => {
            tracing::warn!(runtime_event = "acme.step", domain = %job.host, "签发结果已失效")
        }
        Err(_) => {
            tracing::warn!(runtime_event = "acme.step", domain = %job.host, "ACME 签发结果保存失败")
        }
    }
    drop(guard);
    logs::finish(&state, &job, diagnostics, saved.ok(), result.err(), next).await;
}

async fn issue(
    state: &State,
    issuer: &dyn Issuer,
    job: &DomainAcmeJob,
    (authority, inherited): (AcmeAuthority, Option<AcmeEab>),
    diagnostics: &logs::Diagnostics,
) -> Result<Prepared, IssueError> {
    let cipher = state
        .domain_key_cipher
        .as_ref()
        .ok_or(IssueError::Unavailable)?;
    let credentials = if job.policy.provider == DomainAcmeProvider::Http01 {
        if job.host.starts_with("*.") {
            return Err(IssueError::Provider);
        }
        Credentials::default()
    } else if let Some(id) = &job.policy.credential_id {
        Credentials::resolve_reference(state, &job.owner, job.policy.provider, id).await?
    } else {
        // 保留未重新保存的策略原有续签能力，新策略不再写入独立密文。
        let plaintext = cipher
            .open_domain_acme_credentials(
                &job.owner,
                &job.host,
                job.policy.provider,
                &job.sealed_credentials,
            )
            .map_err(|_| IssueError::Credential)?;
        let mut credentials: Credentials =
            serde_json::from_str(&plaintext).map_err(|_| IssueError::Credential)?;
        credentials.normalize();
        if !credentials.valid_for(job.policy.provider) {
            return Err(IssueError::Credential);
        }
        credentials
    };
    // 密文只绑定持久化的域名策略，继承全局配置必须在解封后进行。
    let secrets = Secrets::open(state, &job.owner, &job.host, &job.policy)
        .map_err(|_| IssueError::Credential)?;
    let mut options = job.policy.options.clone();
    let eab = if options.authority.is_none() {
        inherited
    } else {
        secrets.eab
    };
    options.authority = Some(authority);
    options
        .validate(job.policy.provider)
        .map_err(|_| IssueError::Provider)?;
    if let Some(binding) = &eab {
        binding.validate().map_err(|_| IssueError::Credential)?;
    } else if options
        .authority
        .as_ref()
        .is_some_and(|value| value.requires_eab())
    {
        return Err(IssueError::Credential);
    }
    let key = match options.key_source.as_str() {
        "random" => None,
        "custom" => Some(secrets.key.ok_or(IssueError::Credential)?),
        "reuse" => {
            let domain = state
                .db
                .public_domain(&job.host)
                .await
                .map_err(|_| IssueError::Unavailable)?
                .filter(|domain| domain.owner == job.owner)
                .ok_or(IssueError::Certificate)?;
            Some(
                secrets::installed_key(state, &domain)
                    .await
                    .map_err(|_| IssueError::Certificate)?,
            )
        }
        _ => return Err(IssueError::Credential),
    };
    let private_key_pem = if let Some(key) = key {
        Some(
            secrets::checked_key(key, &options)
                .await
                .map_err(|_| IssueError::Credential)?,
        )
    } else {
        None
    };
    let result = issuer
        .issue(IssueRequest {
            host: job.host.clone(),
            email: job.policy.email.clone(),
            provider: job.policy.provider,
            credentials,
            options,
            eab,
            private_key_pem,
            diagnostics: diagnostics.clone(),
        })
        .await?;
    diagnostics.lock().unwrap_or_else(|p| p.into_inner()).stage = "download".into();
    let cipher = cipher.clone();
    let owner = job.owner.clone();
    let primary = job.host.clone();
    let options = job.policy.options.clone();
    let days = job.policy.renew_before_days;
    tokio::task::spawn_blocking(move || prepare(&cipher, &owner, primary, options, days, result))
        .await
        .map_err(|_| IssueError::Unavailable)?
}

/// 一个订单只校验证书链一次。所有 SAN 必须与申请清单精确匹配，再按各自域名封装私钥。
fn prepare(
    cipher: &DeviceKeyCipher,
    owner: &str,
    primary: String,
    options: tunnel_storage::AcmeOptions,
    days: u16,
    result: IssuedCertificate,
) -> Result<Prepared, IssueError> {
    let order = ValidatedOrder::new(&primary, &options, days, result)?;
    let mut members = Vec::with_capacity(1 + options.additional_domains.len());
    for host in std::iter::once(primary).chain(options.additional_domains) {
        let (certificate, material) =
            order.seal(cipher, owner, &host, DomainCertificate::resource_id(&host))?;
        members.push((host, certificate, material));
    }
    Ok(Prepared {
        members,
        next: order.next,
    })
}
