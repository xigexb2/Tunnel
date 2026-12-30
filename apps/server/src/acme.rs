//! 在服务端进程内执行 ACME 签发，不启动外部客户端进程。

use anyhow::Result;
use instant_acme::{
    AuthorizationStatus, ChallengeType, Identifier, NewOrder, OrderStatus, RetryPolicy,
};
use std::{
    future::{Future, pending},
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{fs, sync::RwLock};
mod account;
mod dns;
mod dns_baidu;
mod dns_cloud;
mod dns_cn;
mod dns_extra;
mod dns_huawei;
mod dns_public;
mod dns_route53;
mod dns_signed;
mod files;
mod http_client;
mod progress;
mod signing;

use files::{ChallengeCleanup, DnsCleanup, set_private_directory, valid_email, valid_host};
use progress::{Progress, step};
use tunnel_management::{
    DownloadProxies,
    acme::{Availability, IssueError, IssueRequest, IssuedCertificate, Issuer},
};
use tunnel_session::State;
use tunnel_storage::DomainAcmeProvider;

/// 纯 Rust ACME 签发器。账户密钥和挑战文件都由当前进程管理。
pub(crate) struct Renewal {
    issuer: Option<Arc<dyn Issuer>>,
    proxies: Arc<RwLock<Option<DownloadProxies>>>,
}

impl Renewal {
    /// 配置与服务端同进程运行的纯 Rust ACME 签发器。
    pub(crate) fn load(staging: bool) -> Result<Self> {
        let directory = std::env::temp_dir().join(format!("tunnel-acme-{}", std::process::id()));
        let proxies = Arc::new(RwLock::new(None));
        let issuer = Arc::new(RustAcme::new(directory, staging, proxies.clone())?);
        Ok(Self {
            issuer: Some(issuer),
            proxies,
        })
    }
    pub(crate) fn availability(&self) -> Availability {
        Availability(self.issuer.is_some())
    }
    /// 注入系统代理存储，签发任务会按每次请求读取当前配置。
    pub(crate) async fn bind_proxies(&self, proxies: DownloadProxies) {
        *self.proxies.write().await = Some(proxies);
    }
    pub(crate) async fn run(&self, state: Arc<State>) {
        let Some(issuer) = &self.issuer else {
            return pending().await;
        };
        let (_keep_open, stop) = tokio::sync::watch::channel(false);
        tunnel_management::acme::run(state, issuer.clone(), stop).await;
    }
}

struct RustAcme {
    state_dir: PathBuf,
    staging: bool,
    proxies: Arc<RwLock<Option<DownloadProxies>>>,
}
impl RustAcme {
    fn new(
        state_dir: PathBuf,
        staging: bool,
        proxies: Arc<RwLock<Option<DownloadProxies>>>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&state_dir)?;
        set_private_directory(&state_dir)?;
        Ok(Self {
            state_dir,
            staging,
            proxies,
        })
    }
    async fn issue_once(&self, request: IssueRequest) -> Result<IssuedCertificate, IssueError> {
        let mut cleanup = None;
        let progress = Progress::new(&request);
        let result = self.issue_inner(request, &mut cleanup, &progress).await;
        if let Err(error) = &result {
            progress.failed(error);
        }
        if let Some(mut cleanup) = cleanup
            && !cleanup.is_empty()
        {
            if cleanup.cleanup().await.is_err() {
                progress.cleanup("failed");
                progress.reason("dns_cleanup");
                return result.and(Err(IssueError::Provider));
            }
            progress.cleanup("completed");
        }
        result
    }

    async fn issue_inner(
        &self,
        request: IssueRequest,
        cleanup: &mut Option<DnsCleanup>,
        progress: &Progress,
    ) -> Result<IssuedCertificate, IssueError> {
        let IssueRequest {
            host,
            email,
            provider,
            credentials,
            diagnostics: _,
            mut options,
            eab,
            private_key_pem,
        } = request;
        if !valid_host(&host)
            || !valid_email(&email)
            || (provider == DomainAcmeProvider::Http01
                && (host.starts_with("*.")
                    || options
                        .additional_domains
                        .iter()
                        .any(|name| name.starts_with("*."))))
        {
            return Err(IssueError::Credential);
        }
        options
            .validate(provider)
            .map_err(|_| IssueError::Credential)?;
        if options.key_source == "random"
            && !matches!(
                options.key_algorithm.as_str(),
                "EC256" | "EC384" | "RSA2048" | "RSA3072" | "RSA4096" | "RSA8192"
            )
        {
            return Err(IssueError::Credential);
        }
        let authority = options.authority.as_mut().ok_or(IssueError::Credential)?;
        if self.staging {
            authority.issuer = "letsencrypt_staging".into();
            authority.directory_url = None;
        }
        let order_timeout = authority.order_timeout_seconds;
        let directory = authority.directory().map_err(|_| IssueError::Credential)?;
        step!(progress, "prepare", "正在连接 ACME 机构并准备签发账号");
        let account = self
            .account(&directory, &email, eab.as_ref(), authority.proxy_id)
            .await?;
        let validation_proxy = if provider == DomainAcmeProvider::Http01 {
            None
        } else {
            self.proxy(authority.proxy_id).await?
        };
        let dns_provider = if provider == DomainAcmeProvider::Http01 {
            None
        } else {
            Some(Arc::from(
                dns_cloud::build(
                    provider,
                    &credentials,
                    dns_cloud::client(validation_proxy.as_ref())
                        .map_err(|_| IssueError::Unavailable)?,
                )
                .map_err(|_| IssueError::Credential)?,
            ))
        };
        if let Some(provider_impl) = dns_provider.clone() {
            *cleanup = Some(DnsCleanup::new(provider_impl));
        }
        let mut names = Vec::with_capacity(options.additional_domains.len() + 1);
        names.push(host.clone());
        names.extend(options.additional_domains.iter().cloned());
        let identifiers: Vec<_> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut new_order = NewOrder::new(&identifiers);
        if let Some(profile) = options.profile.as_deref() {
            new_order = new_order.profile(profile);
        }
        step!(progress, "order", "正在提交 ACME 订单");
        let mut order = account
            .new_order(&new_order)
            .await
            .map_err(|_| IssueError::Provider)?;
        let challenge_root = self
            .state_dir
            .join(format!("challenge-{}", uuid::Uuid::new_v4()));
        let _cleanup = ChallengeCleanup::create(&challenge_root).await?;
        let guard = if provider == DomainAcmeProvider::Http01 {
            Some(
                tunnel_gateway::acme_http::register_names(
                    &host,
                    &options.additional_domains,
                    &challenge_root,
                )
                .await
                .map_err(|_| IssueError::Unavailable)?,
            )
        } else {
            None
        };
        step!(progress, "challenge", "正在读取 ACME 域名验证要求");
        let mut authzs = order.authorizations();
        while let Some(result) = authzs.next().await {
            let mut authz = result.map_err(|_| IssueError::Provider)?;
            if authz.status == AuthorizationStatus::Valid {
                tracing::info!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %host, "复用 ACME 已有的有效授权");
                continue;
            }
            if provider == DomainAcmeProvider::Http01 {
                step!(progress, "challenge", "正在准备 HTTP-01 验证文件");
                let mut challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or(IssueError::Provider)?;
                let token = challenge.token.clone();
                let value = challenge.key_authorization().as_str().to_owned();
                fs::write(
                    challenge_root
                        .join(".well-known/acme-challenge")
                        .join(token),
                    value,
                )
                .await
                .map_err(|_| IssueError::Unavailable)?;
                challenge
                    .set_ready()
                    .await
                    .map_err(|_| IssueError::Provider)?;
            } else {
                let provider_impl = dns_provider.as_ref().ok_or(IssueError::Provider)?;
                let mut challenge = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or(IssueError::Provider)?;
                let domain = challenge.identifier().to_string();
                let domain = domain.strip_prefix("*.").unwrap_or(&domain);
                // 服务端响应不得指定订单之外的 DNS 写入目标或日志内容。
                if !names
                    .iter()
                    .any(|name| name.trim_start_matches("*.").eq_ignore_ascii_case(domain))
                {
                    return Err(IssueError::Provider);
                }
                let name = format!("_acme-challenge.{domain}");
                let value = challenge.key_authorization().dns_value();
                let ttl = options.dns_ttl_seconds.unwrap_or(300);
                step!(progress, "challenge", domain, "正在写入 DNS 验证 TXT 记录");
                let lease = dns::retry_with_backoff(
                    domain,
                    || provider_impl.upsert_txt(&name, &value, ttl),
                    3,
                    Duration::from_secs(1),
                    Duration::from_secs(8),
                )
                .await
                .map_err(|_| {
                    progress.reason("dns_present");
                    IssueError::Provider
                })?;
                progress.cleanup("pending");
                cleanup.as_mut().ok_or(IssueError::Unavailable)?.push(lease);
                step!(progress, "propagation", domain, "正在等待 DNS 验证记录传播");
                dns::wait_for_txt(
                    &name,
                    &value,
                    &options.dns_resolvers,
                    options.dns_wait_seconds,
                    options.dns_timeout_seconds,
                    validation_proxy.as_ref(),
                )
                .await
                .map_err(|_| {
                    progress.reason("dns_propagation");
                    IssueError::Timeout
                })?;
                step!(
                    progress,
                    "validation",
                    domain,
                    "DNS 验证记录已可见，正在请求 ACME 验证"
                );
                challenge
                    .set_ready()
                    .await
                    .map_err(|_| IssueError::Provider)?;
            }
        }
        drop(authzs);
        step!(progress, "validation", "正在等待 ACME 机构确认域名验证结果");
        let retry_policy = RetryPolicy::new()
            .initial_delay(Duration::from_secs(2))
            .backoff(2.0)
            .timeout(Duration::from_secs(order_timeout.into()));
        if order
            .poll_ready(&retry_policy)
            .await
            .map_err(|_| IssueError::Timeout)?
            != OrderStatus::Ready
        {
            return Err(IssueError::Provider);
        }
        step!(progress, "validation", "正在生成并提交证书签名请求");
        let (csr, signing_key) = signing::signing_request(
            &names,
            &options.key_algorithm,
            options.omit_common_name,
            private_key_pem,
        )?;
        order
            .finalize_csr(&csr)
            .await
            .map_err(|_| IssueError::Certificate)?;
        step!(progress, "download", "正在等待并下载 ACME 证书链");
        let certificate_pem = order
            .poll_certificate(&retry_policy)
            .await
            .map_err(|_| IssueError::Certificate)?;
        tracing::warn!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %host, provider = provider.as_str(), "ACME 证书链下载成功，等待校验与发布");
        let suggested_renewal_at = if options.disable_ari {
            None
        } else {
            self.ari_suggested_at(&account, &certificate_pem).await
        };
        drop(guard);
        Ok(IssuedCertificate {
            certificate_pem,
            private_key_pem: signing_key,
            suggested_renewal_at,
        })
    }
}

impl Issuer for RustAcme {
    fn issuer_name<'a>(&self, authority: &'a tunnel_storage::AcmeAuthority) -> &'a str {
        if self.staging {
            "letsencrypt_staging"
        } else {
            &authority.issuer
        }
    }

    fn issue(
        &self,
        request: IssueRequest,
    ) -> Pin<Box<dyn Future<Output = Result<IssuedCertificate, IssueError>> + Send + '_>> {
        Box::pin(self.issue_once(request))
    }
}
