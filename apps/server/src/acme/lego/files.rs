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

    /// lego 在读取机构目录之前就保存空注册信息。若机构明确否认此账户，
    /// 在订单锁内整体隔离未注册目录，避免下一次注册覆盖原有私钥。
    pub(super) async fn isolate_unregistered(
        &self,
        server: &str,
        account_id: &str,
    ) -> io::Result<()> {
        let authority = server
            .parse::<hyper::Uri>()
            .ok()
            .and_then(|uri| {
                uri.authority()
                    .map(|value| value.as_str().replace(':', "_"))
            })
            .ok_or(ErrorKind::InvalidInput)?;
        if account_id.len() != 64
            || !account_id.bytes().all(|v| v.is_ascii_hexdigit())
            || !matches!(
                Path::new(&authority).components().next(),
                Some(std::path::Component::Normal(_))
            )
            || authority.contains(['/', '\\'])
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut path = self.path.clone();
        for component in ["accounts", &authority, account_id] {
            path.push(component);
            let metadata = tokio::fs::symlink_metadata(&path).await?;
            if !metadata.is_dir() || redirected(&metadata) {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        let metadata = path.join("account.json");
        let info = tokio::fs::symlink_metadata(&metadata).await?;
        if redirected(&info) || !info.is_file() || info.len() > 16 * 1024 {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut json = Vec::new();
        tokio::fs::File::open(metadata)
            .await?
            .take(16 * 1024 + 1)
            .read_to_end(&mut json)
            .await?;
        let record: serde_json::Value =
            serde_json::from_slice(&json).map_err(|_| ErrorKind::InvalidData)?;
        if record.get("id").and_then(|item| item.as_str()) != Some(account_id)
            || record.get("server").and_then(|item| item.as_str()) != Some(server)
            || !record
                .get("registration")
                .is_some_and(serde_json::Value::is_null)
        {
            return Err(ErrorKind::InvalidData.into());
        }
        let isolated = self
            .path
            .join(format!("unregistered-{}", uuid::Uuid::new_v4()));
        tokio::fs::rename(path, isolated).await
    }

    /// 按各自大小上限读取签发后的证书链和对应私钥
    pub(super) async fn read_certificate(
        &self,
        key: Option<Zeroizing<String>>,
    ) -> Result<IssuedCertificate, IssueError> {
        let mut certificate_pem =
            read_pem(&self.output.join(CERTIFICATE_FILE), MAX_CERTIFICATE).await?;
        // lego 默认捆绑中间证书。若仅写出叶证书，补齐分离的颁发链后再交给网关验签。
        if chain_length(&certificate_pem)? == 1 {
            let issuer = read_pem(&self.output.join("tunnel.issuer.crt"), MAX_CERTIFICATE).await?;
            certificate_pem.push('\n');
            certificate_pem.push_str(&issuer);
        }
        if certificate_pem.len() as u64 > MAX_CERTIFICATE || chain_length(&certificate_pem)? < 2 {
            return Err(IssueError::Certificate);
        }
        let private_key_pem = match key {
            Some(key) => key,
            None => read_pem(&self.output.join(KEY_FILE), MAX_PRIVATE_KEY).await?,
        };
        Ok(IssuedCertificate {
            certificate_pem: certificate_pem.to_string(),
            private_key_pem,
            suggested_renewal_at: None,
        })
    }

    fn clear_artifacts(&self) -> io::Result<()> {
        let mut result = Ok(());
        if let Err(error) = fs::remove_file(self.path.join("order.csr"))
            && error.kind() != ErrorKind::NotFound
        {
            result = Err(error);
        }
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

fn chain_length(pem: &str) -> Result<usize, IssueError> {
    rustls_pemfile::certs(&mut pem.as_bytes())
        .try_fold(0, |total, item| item.map(|_| total + 1))
        .map_err(|_| IssueError::Certificate)
}

/// 每个订单独占一个短期验证目录，避免跨订单继续响应旧的挑战。
pub(super) struct ChallengeRoot(PathBuf);

impl ChallengeRoot {
    pub(super) fn create(base: &Path) -> Result<Self, IssueError> {
        let path = base.join(format!("challenge-{}", uuid::Uuid::new_v4()));
        private_dir(&path).map_err(|_| IssueError::Unavailable)?;
        Ok(Self(path))
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ChallengeRoot {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && error.kind() != ErrorKind::NotFound
        {
            tracing::warn!("无法清理本次 HTTP-01 临时目录");
        }
    }
}
