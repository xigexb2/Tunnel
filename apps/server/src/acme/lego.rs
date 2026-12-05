//! 通过独立进程执行 ACME DNS-01 签发。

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

const PRODUCTION_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
const STAGING_DIRECTORY: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const ISSUE_TIMEOUT: Duration = Duration::from_secs(7 * 60);

/// 持有签发程序路径与 ACME 账户工作目录
pub(super) struct Lego {
    executable: PathBuf,
    state_dir: PathBuf,
    directory: &'static str,
}

impl Lego {
    // 内置签发仅面向 Let's Encrypt，这两个目录只支持传统证书算法。
    pub(super) const SUPPORTS_PQC: bool = false;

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
        let (mode, directory) = if staging {
            ("staging", STAGING_DIRECTORY)
        } else {
            ("production", PRODUCTION_DIRECTORY)
        };
        let state_dir = absolute(state_dir).context("无法解析 ACME 状态目录")?;
        files::private_dir(&state_dir).context("无法准备 ACME 私有状态目录")?;
        let state_dir = state_dir.join(mode);
        files::private_dir(&state_dir).context("无法准备 ACME 环境状态目录")?;
        Ok(Self {
            executable,
            state_dir,
            directory,
        })
    }

    async fn issue_once(&self, request: IssueRequest) -> Result<IssuedCertificate, IssueError> {
        let IssueRequest {
            host,
            email,
            provider,
            credentials,
        } = request;
        if !valid_host(&host) || !valid_email(&email) {
            return Err(IssueError::Credential);
        }
        let workspace = Workspace::open(&self.state_dir, &host)?;
        let account_id = format!(
            "{:x}",
            Sha256::digest(email.to_ascii_lowercase().as_bytes())
        );
        let mut command = Command::new(&self.executable);
        command
            .env_clear()
            .current_dir(workspace.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .args(["run", "--path"])
            .arg(workspace.path())
            .args(["--server", self.directory])
            .args(["--email", &email, "--account-id", &account_id])
            .args(["--key-type", "EC256", "--accept-tos", "--domains", &host])
            .args(["--cert.name", files::CERTIFICATE_NAME]);
        // 凭据仅进入对应服务商的子进程环境。受控目录隔离默认云配置。
        #[cfg(unix)]
        command.env("HOME", workspace.path());
        #[cfg(windows)]
        command
            .env("USERPROFILE", workspace.path())
            .creation_flags(0x0800_0000);
        provider::configure(&mut command, provider, &credentials)?;
        // Tokio 已移交子进程启动参数，及时释放父进程持有的凭据。
        let mut child = command.spawn().map_err(|_| IssueError::Unavailable)?;
        drop(command);
        drop(credentials);

        // 调用方取消时先停止并回收子进程，再释放目录锁和清理产物。
        let (active, mut canceled) = oneshot::channel::<()>();
        let result = tokio::spawn(async move {
            let status = tokio::select! {
                biased;
                _ = &mut canceled => Err(IssueError::Unavailable),
                result = timeout(ISSUE_TIMEOUT, child.wait()) => match result {
                    Ok(result) => result.map_err(|_| IssueError::Unavailable),
                    Err(_) => Err(IssueError::Timeout),
                },
            };
            let status = match status {
                Ok(status) => status,
                Err(error) => {
                    let _ = child.kill().await;
                    return Err(error);
                }
            };
            if !status.success() {
                return Err(IssueError::Provider);
            }
            workspace.read_certificate().await
        })
        .await;
        drop(active);
        result.map_err(|_| IssueError::Unavailable)?
    }
}

impl Issuer for Lego {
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
