//! 独立SSL证书使用自己的任务租约，DNS-01 从所属账号读取共享凭据。

use super::{
    Credentials, IssueError, IssueRequest, Issuer, global,
    order::ValidatedOrder,
    valid_email,
    worker::{ISSUE_TIMEOUT, RETRY_SECS, retry_at},
};
use std::sync::{Arc, Mutex};
use tokio::time::timeout;
use tunnel_pki::now;
use tunnel_session::State;
use tunnel_storage::{
    AcmeOptions, CertificateAcmeJob, CertificateAcmeMaterial, DeviceKeyCipher, DomainAcmeLog,
    DomainAcmeProvider, DomainCertificate,
};

/// 仅对已经显式执行过的资源调度重试和续签。提交时复核租约及两个配置版本。
pub(super) async fn process(state: Arc<State>, issuer: Arc<dyn Issuer>, job: CertificateAcmeJob) {
    tracing::info!(target: "tunnel_console::management", runtime_event = "acme.step", domain = job.domains.first().map_or("",String::as_str), certificate = %job.certificate_id, revision = job.revision, count = job.domains.len(), "开始执行独立证书签发");
    let result = timeout(ISSUE_TIMEOUT, issue(&state, issuer.as_ref(), &job))
        .await
        .unwrap_or(Err(IssueError::Timeout));
    let _guard = state.mapping_gate.write().await;
    let stamp = now();
    let id = &job.certificate_id;
    let (next, outcome) = match &result {
        Ok((material, next)) => ((*next).max(stamp.saturating_add(RETRY_SECS)), Ok(material)),
        Err(error) => (
            retry_at(
                stamp,
                id,
                job.failure_count,
                AcmeOptions::default().max_retries,
            ),
            Err(*error),
        ),
    };
    let primary = job.domains.first().map_or("", String::as_str);
    let saved = state
        .db
        .finish_certificate_acme_job(&job, stamp, next, outcome)
        .await;
    match saved {
        Ok(true) => match result {
            Ok((material, _)) => {
                if !material.members.is_empty() {
                    state.domain_certificates_changed.send_replace(());
                }
                state
                    .history
                    .operation(&job.owner, id, "renew", "public_certificate");
                tracing::warn!(runtime_event = "acme.step", domain = primary, certificate = %id, renewal_at = next, count = job.domains.len(), "独立证书签发成功");
            }
            Err(error) => {
                tracing::warn!(runtime_event = "acme.step", domain = primary, certificate = %id, code = error.as_str(), next_attempt_at = ?(next != i64::MAX).then_some(next), "独立证书签发失败");
            }
        },
        Ok(false) => {
            tracing::warn!(runtime_event = "acme.step", domain = primary, certificate = %id, revision = job.revision, "独立证书签发结果未发布，请检查任务租约、证书版本和绑定域名")
        }
        Err(_) => {
            tracing::warn!(runtime_event = "acme.step", domain = primary, certificate = %id, "独立证书签发结果保存失败")
        }
    }
}

async fn issue(
    state: &State,
    issuer: &dyn Issuer,
    job: &CertificateAcmeJob,
) -> Result<(CertificateAcmeMaterial, i64), IssueError> {
    let cipher = state
        .domain_key_cipher
        .clone()
        .ok_or(IssueError::Unavailable)?;
    let domains = AcmeOptions::normalize_certificate_domains(&job.domains, job.provider)
        .map_err(|_| IssueError::Provider)?;
    let (primary, additional) = domains.split_first().ok_or(IssueError::Provider)?;
    let hosts = state
        .db
        .public_certificate_domain_hosts(&job.certificate_id, &job.owner)
        .await
        .map_err(|_| IssueError::Unavailable)?;
    // 先检查已绑定域名，避免提交无法发布的订单。实际证书还要按 TLS 规则再次校验。
    if !hosts.iter().all(|host| covers(&domains, host)) {
        return Err(IssueError::Certificate);
    }
    let (authority, eab) = global::resolve(state)
        .await
        .map_err(|_| IssueError::Credential)?;
    if !valid_email(&job.email) || (authority.requires_eab() && eab.is_none()) {
        return Err(IssueError::Credential);
    }
    let name = issuer.issuer_name(&authority).to_owned();
    let options = AcmeOptions {
        authority: Some(authority),
        additional_domains: additional.to_vec(),
        dns_ttl_seconds: job.provider.min_ttl().map(|minimum| minimum.max(300)),
        ..AcmeOptions::default()
    };
    options
        .validate(job.provider)
        .map_err(|_| IssueError::Provider)?;
    // 独立任务没有域名策略的外键，运行状态由资源任务记录，禁止写入域名续签日志。
    let diagnostics = Arc::new(Mutex::new(DomainAcmeLog {
        started_at: now(),
        finished_at: None,
        provider: job.provider.as_str().into(),
        issuer: name,
        domain_count: domains.len() as i64,
        key_algorithm: options.key_algorithm.clone(),
        status: "running".into(),
        stage: "prepare".into(),
        cleanup: "not_needed".into(),
        reason: None,
        next_attempt_at: None,
    }));
    let primary = primary.clone();
    let credentials = credentials(state, &cipher, job).await?;
    tracing::info!(target: "tunnel_console::management", runtime_event = "acme.step", certificate = %job.certificate_id, provider = job.provider.as_str(), "正在向 ACME 机构申请证书");
    let result = issuer
        .issue(IssueRequest {
            host: primary.clone(),
            email: job.email.clone(),
            provider: job.provider,
            credentials,
            options: options.clone(),
            eab,
            private_key_pem: None,
            diagnostics,
        })
        .await?;
    let owner = job.owner.clone();
    let id = job.certificate_id.clone();
    let days = job.renew_before_days;
    tokio::task::spawn_blocking(move || {
        let order = ValidatedOrder::new(&primary, &options, days, result)?;
        let (certificate, material) = order.seal(&cipher, &owner, &format!("resource:{id}"), id)?;
        let mut members = Vec::with_capacity(hosts.len());
        for host in hosts {
            order.check_host(&host)?;
            let (summary, sealed) = order.seal(
                &cipher,
                &owner,
                &host,
                DomainCertificate::resource_id(&host),
            )?;
            members.push((host, summary, sealed));
        }
        let material = CertificateAcmeMaterial {
            certificate,
            material,
            algorithm: options.key_algorithm,
            members,
        };
        Ok((material, order.next))
    })
    .await
    .map_err(|_| IssueError::Unavailable)?
}

fn covers(domains: &[String], host: &str) -> bool {
    domains.iter().any(|name| {
        name == host
            || name.strip_prefix("*.").is_some_and(|suffix| {
                host.split_once('.')
                    .is_some_and(|(_, parent)| parent == suffix)
            })
    })
}

async fn credentials(
    state: &State,
    cipher: &DeviceKeyCipher,
    job: &CertificateAcmeJob,
) -> Result<Credentials, IssueError> {
    if job.provider == DomainAcmeProvider::Http01 {
        return Ok(Credentials::default());
    }
    let sealed = job
        .sealed_credentials
        .as_deref()
        .ok_or(IssueError::Credential)?;
    if let Some(id) = tunnel_storage::acme_credential_id(sealed) {
        return Credentials::resolve_reference(state, &job.owner, job.provider, id).await;
    }
    // 既有独立密文仅支持读取，配置改为引用后不得回退到旧密钥。
    let plaintext = cipher
        .open_public_certificate_issuance_credentials(&job.owner, &job.certificate_id, sealed)
        .map_err(|_| IssueError::Credential)?;
    let mut credentials: Credentials =
        serde_json::from_str(&plaintext).map_err(|_| IssueError::Credential)?;
    credentials.normalize();
    if !credentials.valid_for(job.provider) {
        return Err(IssueError::Credential);
    }
    Ok(credentials)
}
