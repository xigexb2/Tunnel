//! ACME 签发过程中的临时文件与 DNS TXT 资源清理。

use super::dns::{DnsProvider, TxtLeaseSet};
use anyhow::Result;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::fs;
use tunnel_management::acme::IssueError;

/// DNS TXT 记录的所有权绑定到当前签发任务，异常返回和取消时都执行清理。
pub(super) struct DnsCleanup {
    provider: Arc<dyn DnsProvider>,
    leases: TxtLeaseSet,
}

impl DnsCleanup {
    pub(super) fn new(provider: Arc<dyn DnsProvider>) -> Self {
        Self {
            provider,
            leases: TxtLeaseSet::default(),
        }
    }

    pub(super) fn push(&mut self, lease: super::dns::TxtLease) {
        self.leases.push(lease);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.leases.is_empty()
    }

    pub(super) async fn cleanup(&mut self) -> Result<()> {
        self.leases.cleanup(self.provider.as_ref()).await
    }
}

impl Drop for DnsCleanup {
    fn drop(&mut self) {
        let mut leases = std::mem::take(&mut self.leases);
        if leases.is_empty() {
            return;
        }
        let provider = self.provider.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tracing::warn!(target: "tunnel_console::server",
                runtime_event = "acme.step",
                "签发任务中断，正在补偿清理 DNS 验证记录"
            );
            handle.spawn(async move {
                let _ = leases.cleanup(provider.as_ref()).await;
            });
        } else {
            tracing::warn!(target: "tunnel_console::server",
                runtime_event = "acme.step",
                "签发任务中断，无法清理 DNS 验证记录，请人工核对"
            );
        }
    }
}

/// 挑战目录的所有权绑定到当前签发任务，异常返回和取消时都执行清理。
pub(super) struct ChallengeCleanup {
    path: PathBuf,
}

impl ChallengeCleanup {
    pub(super) async fn create(path: &Path) -> Result<Self, IssueError> {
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

pub(super) async fn write_private_file(path: &Path, data: &[u8]) -> Result<(), IssueError> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, data)
        .await
        .map_err(|_| IssueError::Unavailable)?;
    set_private_file(&temporary).map_err(|_| IssueError::Unavailable)?;
    fs::rename(temporary, path)
        .await
        .map_err(|_| IssueError::Unavailable)
}

pub(super) fn set_private_directory(path: &Path) -> Result<()> {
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

pub(super) fn valid_host(host: &str) -> bool {
    host.contains('.')
        && host.parse::<std::net::Ipv4Addr>().is_err()
        && tunnel_storage::normalize_public_domain(host).is_ok_and(|name| name == host)
}

pub(super) fn valid_email(email: &str) -> bool {
    email.len() <= 254
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && valid_host(&domain.to_ascii_lowercase())
        })
}
