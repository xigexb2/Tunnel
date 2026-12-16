//! 通过独立进程执行 ACME DNS-01 和 HTTP-01 签发。

mod advanced;
mod ari;
mod csr;
mod diagnostics;
mod files;
mod provider;

use anyhow::{Context, Result, ensure};
use files::Workspace;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    net::Ipv4Addr,
    path::{PathBuf, absolute},
    pin::Pin,
    process::Stdio,
    time::Duration,
};
use tokio::{process::Command, sync::oneshot, time::timeout};
use tunnel_management::acme::{IssueError, IssueRequest, IssuedCertificate, Issuer};
use tunnel_storage::normalize_public_domain;

/// 持有签发程序路径与 ACME 账户工作目录
pub(super) struct Lego {
    executable: PathBuf,
    state_dir: PathBuf,
    staging: bool,
}

impl Lego {
    /// 建立指定账户工作空间并保存签发环境配置
    pub(super) fn new(executable: PathBuf, state_dir: PathBuf, staging: bool) -> Result<Self> {
        let executable = absolute(executable).context("无法解析 ACME lego 程序路径")?;
        ensure!(executable.is_file(), "ACME lego 程序文件不存在");
        #[cfg(windows)]
        ensure!(
            executable
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe")),
            "Windows ACME lego 程序必须为 exe 文件"
        );
        let mode = if staging { "staging" } else { "production" };
        let state_dir = absolute(state_dir).context("无法解析 ACME 状态目录")?;
        files::private_dir(&state_dir).context("无法准备 ACME 私有状态目录")?;
        let state_dir = state_dir.join(mode);
        files::private_dir(&state_dir).context("无法准备 ACME 环境状态目录")?;
        Ok(Self {
            executable,
            state_dir,
            staging,
        })
    }

    async fn issue_once(&self, request: IssueRequest) -> Result<IssuedCertificate, IssueError> {
        let IssueRequest {
            host,
            email,
            provider,
            mut credentials,
            diagnostics,
            mut options,
            mut eab,
            private_key_pem,
        } = request;
        credentials.normalize();
        if !valid_host(&host) || !valid_email(&email) {
            return Err(IssueError::Credential);
        }
        let authority = options.authority.as_mut().ok_or(IssueError::Credential)?;
        if self.staging {
            // 进程级测试模式是硬边界，绝不能向测试机构发送其他机构的绑定凭据。
            authority.issuer = "letsencrypt_staging".into();
            authority.directory_url = None;
            eab = None;
        }
        let directory = if authority.issuer == "sslcom"
            && authority.directory_url.is_none()
            && options.key_algorithm.starts_with("EC")
        {
            "https://acme.ssl.com/sslcom-dv-ecc".to_owned()
        } else {
            authority.directory().map_err(|_| IssueError::Credential)?
        };
        let seconds = authority.order_timeout_seconds;
        let mut account = Sha256::new();
        account.update(directory.as_bytes());
        account.update([0]);
        account.update(email.to_ascii_lowercase().as_bytes());
        if let Some(binding) = eab.as_ref() {
            account.update([0]);
            account.update(binding.kid.as_bytes());
        }
        let account_id = format!("{:x}", account.finalize());
        let workspace = Workspace::open(&self.state_dir, &format!("{account_id}:{host}"))?;
        let mut command = Command::new(&self.executable);
        command
            .env_clear()
            .current_dir(workspace.path())
            .stdin(Stdio::null())
            .env("LEGO_LOG_FORMAT", "json")
            .env("LEGO_LOG_LEVEL", "info")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .args(["run", "--path"])
            .arg(workspace.path())
            .args(["--server", &directory])
            .args(["--email", &email, "--account-id", &account_id])
            .args(["--key-type", &options.key_algorithm, "--accept-tos"])
            .args(["--cert.timeout", &seconds.to_string()])
            .args(["--cert.name", files::CERTIFICATE_NAME]);
        if let Some(chain) = &options.preferred_chain {
            command.args(["--preferred-chain", chain]);
        }
        if let Some(profile) = &options.profile {
            command.args(["--profile", profile]);
        }
        if let Some(hours) = options.validity_hours {
            let date = chrono::Utc::now() + chrono::Duration::hours(hours.into());
            command.args([
                "--not-after",
                &date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ]);
        }
        let (workspace, private_key_pem) = if let Some(key) = private_key_pem {
            let name = host.clone();
            let policy = options.clone();
            let csr_path = workspace.path().join("order.csr");
            command.arg("--csr").arg(&csr_path);
            // 文件锁由签名任务持有，外层被取消时也不能与下一笔订单交叉写入。
            tokio::task::spawn_blocking(move || {
                csr::write(&csr_path, &name, &key, &policy)?;
                Ok::<_, IssueError>((workspace, Some(key)))
            })
            .await
            .map_err(|_| IssueError::Unavailable)??
        } else {
            if options.key_source != "random" {
                return Err(IssueError::Credential);
            }
            for domain in std::iter::once(&host).chain(&options.additional_domains) {
                command.args(["--domains", domain]);
            }
            if !options.omit_common_name {
                command.arg("--enable-cn");
            }
            (workspace, None)
        };
        // 凭据仅进入对应服务商的子进程环境。受控目录隔离默认云配置。
        #[cfg(unix)]
        command.env("HOME", workspace.path());
        #[cfg(windows)]
        command
            .env("USERPROFILE", workspace.path())
            .creation_flags(0x0800_0000);
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        // HTTP 验证只公开当次随机目录的挑战文件，与账号和证书文件隔离。
        let challenge = if provider == tunnel_storage::DomainAcmeProvider::Http01 {
            if host.starts_with("*.")
                || options
                    .additional_domains
                    .iter()
                    .any(|name| name.starts_with("*."))
            {
                return Err(IssueError::Credential);
            }
            let root = files::ChallengeRoot::create(workspace.path())?;
            let guard = tunnel_gateway::acme_http::register_names(
                &host,
                &options.additional_domains,
                root.path(),
            )
            .await
            .map_err(|_| IssueError::Unavailable)?;
            command.args(["--http", "--http.webroot"]).arg(root.path());
            Some((guard, root))
        } else {
            provider::configure(&mut command, provider, &credentials)?;
            None
        };
        advanced::configure(&mut command, &options, provider, eab.as_ref(), &email).await?;
        drop(eab);
        // Tokio 已移交子进程启动参数，及时释放父进程持有的凭据。
        let mut child = command.spawn().map_err(|_| IssueError::Unavailable)?;
        let stdout = child.stdout.take().ok_or(IssueError::Unavailable)?;
        let stderr = child.stderr.take().ok_or(IssueError::Unavailable)?;
        diagnostics.lock().unwrap_or_else(|p| p.into_inner()).stage = "order".into();
        drop(command);
        drop(credentials);

        // 调用方取消时先停止并回收子进程，再释放目录锁和清理产物。
        let account_server = directory.clone();
        let (active, mut canceled) = oneshot::channel::<()>();
        let result = tokio::spawn(async move {
            // 持有注册和临时目录直到进程退出或已被回收。
            let _challenge = challenge;
            let mut reader = tokio::spawn(diagnostics::read(stdout, stderr, diagnostics.clone()));
            let status = tokio::select! {
                biased;
                _ = &mut canceled => Err(IssueError::Unavailable),
                result = timeout(Duration::from_secs(seconds.into()), child.wait()) => match result {
                    Ok(result) => result.map_err(|_| IssueError::Unavailable),
                    Err(_) => Err(IssueError::Timeout),
                },
            };
            if status.is_err() {
                let _ = child.kill().await;
            }
            // 子进程已经退出，仍要读完管道尾部的清理结果。异常关闭不能证明记录已删除。
            let outcome = match timeout(Duration::from_secs(2), &mut reader).await {
                Ok(result) => result.ok(),
                Err(_) => {
                    reader.abort();
                    let _ = reader.await;
                    None
                }
            };
            let drained = outcome.is_some();
            let normal_exit = status.as_ref().is_ok_and(|s| s.code().is_some());
            {
                let mut log = diagnostics.lock().unwrap_or_else(|p|p.into_inner());
                if log.provider != "http01" && log.cleanup != "failed" {
                    if !normal_exit || !drained {
                        log.cleanup = "unconfirmed".into();
                    } else if log.cleanup == "pending" {
                        log.cleanup = "completed".into();
                    }
                }
                if status.as_ref().is_ok_and(|s|s.success()) {
                    log.stage = "download".into();
                }
            }
            let status = status?;
            if status.code() == Some(1)
                && outcome.is_some_and(|read| read.account_absent)
                && workspace.isolate_unregistered(&account_server, &account_id).await.is_err()
            {
                tracing::warn!("无法隔离未完成注册的 ACME 账户，已保留原有数据");
            }
            if !status.success() {
                return Err(IssueError::Provider);
            }
            workspace.read_certificate(private_key_pem).await
        })
        .await;
        drop(active);
        let mut issued = result.map_err(|_| IssueError::Unavailable)??;
        if !options.disable_ari {
            issued.suggested_renewal_at = ari::suggested(&directory, &issued.certificate_pem).await;
        }
        Ok(issued)
    }
}

impl Issuer for Lego {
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
        && normalize_public_domain(host).is_ok_and(|normalized| normalized == host)
}

fn valid_email(email: &str) -> bool {
    email.len() <= 254
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && local.len() <= 64
                && !local.starts_with(['-', '.'])
                && !local.ends_with('.')
                && !local.contains("..")
                && local.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-')
                })
                && !domain.starts_with("*.")
                && valid_host(&domain.to_ascii_lowercase())
        })
}
