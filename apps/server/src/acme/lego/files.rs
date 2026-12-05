//! 隔离 ACME 账号数据，限制读取证书文件并清除临时产物。

use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, Metadata, OpenOptions},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};
use tokio::io::AsyncReadExt;
use tunnel_management::acme::{IssueError, IssuedCertificate};
use zeroize::Zeroizing;

pub(super) const CERTIFICATE_NAME: &str = "tunnel";
const CERTIFICATE_FILE: &str = "tunnel.crt";
const KEY_FILE: &str = "tunnel.key";
const ARTIFACT_NAMES: [&str; 4] = [
    KEY_FILE,
    "tunnel.json",
    CERTIFICATE_FILE,
    "tunnel.issuer.crt",
];
const MAX_CERTIFICATE: u64 = 64 * 1024;
const MAX_PRIVATE_KEY: u64 = 16 * 1024;

/// 同时保护 ACME 持久账户状态和签发过程产生的临时文件
pub(super) struct Workspace {
    path: PathBuf,
    output: PathBuf,
    _lock: File,
}

impl Workspace {
    /// 按签发域名锁定账户工作区，并清理上次留下的临时材料
    pub(super) fn open(base: &Path, host: &str) -> Result<Self, IssueError> {
        let path = base.join(format!("{:x}", Sha256::digest(host.as_bytes())));
        private_dir(&path).map_err(|_| IssueError::Unavailable)?;
        let lock_path = path.join("issue.lock");
        if let Ok(metadata) = fs::symlink_metadata(&lock_path)
            && (!metadata.is_file() || redirected(&metadata))
        {
            return Err(IssueError::Unavailable);
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(lock_path)
            .map_err(|_| IssueError::Unavailable)?;
        lock.try_lock().map_err(|_| IssueError::Unavailable)?;
        let output = path.join("certificates");
        private_dir(&output).map_err(|_| IssueError::Unavailable)?;
        let workspace = Self {
            path,
            output,
            _lock: lock,
        };
        workspace
            .clear_artifacts()
            .map_err(|_| IssueError::Unavailable)?;
        Ok(workspace)
    }

    /// 返回子进程使用的 ACME 工作目录路径
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// 按各自大小上限读取签发后的证书链和对应私钥
    pub(super) async fn read_certificate(&self) -> Result<IssuedCertificate, IssueError> {
        let certificate_pem =
            read_pem(&self.output.join(CERTIFICATE_FILE), MAX_CERTIFICATE).await?;
        let private_key_pem = read_pem(&self.output.join(KEY_FILE), MAX_PRIVATE_KEY).await?;
        Ok(IssuedCertificate {
            certificate_pem: certificate_pem.to_string(),
            private_key_pem,
        })
    }

    fn clear_artifacts(&self) -> io::Result<()> {
        let mut result = Ok(());
        for name in ARTIFACT_NAMES {
            if let Err(error) = fs::remove_file(self.output.join(name))
                && error.kind() != ErrorKind::NotFound
            {
                result = result.and(Err(error));
            }
        }
        result
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if self.clear_artifacts().is_err() {
            tracing::warn!("无法清理 ACME 签发临时文件");
        }
    }
}

/// 准备私有目录，并校验已有目录类型和权限
pub(super) fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || redirected(&metadata) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "ACME 目录必须为真实目录",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "ACME 目录仅允许服务账号访问",
            ));
        }
    }
    Ok(())
}

fn redirected(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

async fn read_pem(path: &Path, limit: u64) -> Result<Zeroizing<String>, IssueError> {
    let metadata = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|_| IssueError::Certificate)?;
    if !metadata.is_file() || redirected(&metadata) || metadata.len() == 0 || metadata.len() > limit
    {
        return Err(IssueError::Certificate);
    }
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| IssueError::Certificate)?;
    let mut pem = Zeroizing::new(String::with_capacity(metadata.len() as usize));
    let read = file
        .take(limit + 1)
        .read_to_string(&mut pem)
        .await
        .map_err(|_| IssueError::Certificate)?;
    if read == 0 || read as u64 > limit {
        return Err(IssueError::Certificate);
    }
    Ok(pem)
}
