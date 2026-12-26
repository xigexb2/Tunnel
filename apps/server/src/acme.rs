//! 在服务端进程内执行 ACME 签发，不启动外部客户端进程。

use anyhow::Result;
use base64::Engine;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, ExternalAccountKey,
    Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use sha2::Digest;
use std::{
    future::{Future, pending},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{fs, sync::RwLock};
mod http_client;

use http_client::AcmeHttpClient;
use tunnel_management::{
    DownloadProxies,
    acme::{Availability, IssueError, IssueRequest, IssuedCertificate, Issuer},
};
use tunnel_session::State;
use tunnel_storage::{DomainAcmeProvider, normalize_public_domain};
use zeroize::Zeroizing;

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
        let IssueRequest {
            host,
            email,
            provider,
            credentials: _,
            diagnostics,
            mut options,
            eab,
            private_key_pem,
        } = request;
        if provider != DomainAcmeProvider::Http01 {
            return Err(IssueError::Credential);
        }
        if !valid_host(&host)
            || !valid_email(&email)
            || host.starts_with("*.")
            || options
                .additional_domains
                .iter()
                .any(|name| name.starts_with("*."))
        {
            return Err(IssueError::Credential);
        }
        options
            .validate(provider)
            .map_err(|_| IssueError::Credential)?;
        // instant-acme 当前为订单生成 P-384 密钥，先严格限定为 EC384，避免算法标记与私钥不一致。
        if options.key_source != "random"
            || options.key_algorithm != "EC384"
            || private_key_pem.is_some()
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
        let account = self
            .account(&directory, &email, eab.as_ref(), authority.proxy_id)
            .await?;
        let mut names = Vec::with_capacity(options.additional_domains.len() + 1);
        names.push(host.clone());
        names.extend(options.additional_domains.iter().cloned());
        let identifiers: Vec<_> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .map_err(|_| IssueError::Provider)?;
        let challenge_root = self
            .state_dir
            .join(format!("challenge-{}", uuid::Uuid::new_v4()));
        let _cleanup = ChallengeCleanup::create(&challenge_root).await?;
        let guard = tunnel_gateway::acme_http::register_names(
            &host,
            &options.additional_domains,
            &challenge_root,
        )
        .await
        .map_err(|_| IssueError::Unavailable)?;
        let mut authzs = order.authorizations();
        while let Some(result) = authzs.next().await {
            let mut authz = result.map_err(|_| IssueError::Provider)?;
            if authz.status == AuthorizationStatus::Valid {
                continue;
            }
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
        }
        drop(authzs);
        diagnostics.lock().unwrap_or_else(|p| p.into_inner()).stage = "validation".into();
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
        let generated_key = order
            .finalize()
            .await
            .map_err(|_| IssueError::Certificate)?;
        let certificate_pem = order
            .poll_certificate(&retry_policy)
            .await
            .map_err(|_| IssueError::Certificate)?;
        drop(guard);
        Ok(IssuedCertificate {
            certificate_pem,
            private_key_pem: Zeroizing::new(generated_key),
            suggested_renewal_at: None,
        })
    }
    async fn account(
        &self,
        directory: &str,
        email: &str,
        eab: Option<&tunnel_management::acme::AcmeEab>,
        proxy_id: Option<uuid::Uuid>,
    ) -> Result<Account, IssueError> {
        let id = format!("{:x}", sha2::Sha256::digest(directory.as_bytes()));
        let path = self.state_dir.join(format!("account-{id}.json"));
        let proxy = self.proxy(proxy_id).await?;
        let http = AcmeHttpClient::new(proxy).map_err(|_| IssueError::Unavailable)?;
        let builder = Account::builder_with_http(Box::new(http));
        if let Ok(data) = fs::read(&path).await {
            if let Ok(credentials) = serde_json::from_slice::<AccountCredentials>(&data) {
                if let Ok(account) = builder.from_credentials(credentials).await {
                    return Ok(account);
                }
            }
        }
        let contact = format!("mailto:{email}");
        let contact = [contact.as_str()];
        let external = eab.and_then(|value| {
            let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value.hmac.as_bytes())
                .ok()?;
            Some(ExternalAccountKey::new(value.kid.to_string(), &key))
        });
        let proxy = self.proxy(proxy_id).await?;
        let http = AcmeHttpClient::new(proxy).map_err(|_| IssueError::Unavailable)?;
        let builder = Account::builder_with_http(Box::new(http));
        let (account, credentials) = builder
            .create(
                &NewAccount {
                    contact: &contact,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                directory.to_owned(),
                external.as_ref(),
            )
            .await
            .map_err(|_| IssueError::Provider)?;
        let data = serde_json::to_vec(&credentials).map_err(|_| IssueError::Unavailable)?;
        write_private_file(&path, &data).await?;
        Ok(account)
    }

    async fn proxy(
        &self,
        proxy_id: Option<uuid::Uuid>,
    ) -> Result<Option<tunnel_management::AcmeProxy>, IssueError> {
        let Some(id) = proxy_id else {
            return Ok(None);
        };
        let proxies = self.proxies.read().await;
        let store = proxies.as_ref().ok_or(IssueError::Unavailable)?;
        store
            .acme_proxy(id)
            .await
            .map(Some)
            .map_err(|_| IssueError::Unavailable)
    }
}

/// 挑战目录的所有权绑定到当前签发任务，异常返回和取消时都执行清理。
struct ChallengeCleanup {
    path: PathBuf,
}

impl ChallengeCleanup {
    async fn create(path: &Path) -> Result<Self, IssueError> {
        fs::create_dir_all(path.join(".well-known/acme-challenge"))
            .await
            .map_err(|_| IssueError::Unavailable)?;
        set_private_directory(path).map_err(|_| IssueError::Unavailable)?;
        Ok(Self {
            path: path.to_owned(),
        })
    }
}

impl Drop for ChallengeCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn write_private_file(path: &Path, data: &[u8]) -> Result<(), IssueError> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, data)
        .await
        .map_err(|_| IssueError::Unavailable)?;
    set_private_file(&temporary).map_err(|_| IssueError::Unavailable)?;
    fs::rename(temporary, path)
        .await
        .map_err(|_| IssueError::Unavailable)
}

fn set_private_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn set_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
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
fn valid_host(host: &str) -> bool {
    host.contains('.')
        && host.parse::<Ipv4Addr>().is_err()
        && normalize_public_domain(host).is_ok_and(|name| name == host)
}
fn valid_email(email: &str) -> bool {
    email.len() <= 254
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && valid_host(&domain.to_ascii_lowercase())
        })
}
