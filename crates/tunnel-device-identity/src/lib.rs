#![forbid(unsafe_code)]

//! 每次签发先保存候选私钥，收到证书后原子切换身份

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tokio::io::AsyncReadExt;
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::{CONTROL, ENROLL, Request, Response};
use tunnel_transport as wire;
use uuid::Uuid;

pub use wire::{DialConfig, TransportToken, UpstreamProxy};
pub mod mapping_source;

/// 绑定证书、私钥和本代的共享 TLS 配置。
pub struct ActiveIdentity {
    pub identity: Identity,
    pub tls: wire::ClientConnector,
}

#[derive(Clone)]
pub struct Config {
    pub endpoint: String,
    pub root: String,
    pub directory: PathBuf,
    pub transport_token: TransportToken,
    pub dial: DialConfig,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    key: String,
    csr: String,
    #[serde(default)]
    operation_id: Option<Uuid>,
}

impl Config {
    pub fn load(&self) -> Result<ActiveIdentity> {
        let identity: Identity =
            serde_json::from_slice(&fs::read(self.directory.join("current.json"))?)?;
        ensure!(
            identity.expires_at > pki::now(),
            "设备证书已过期，请重新取得注册授权"
        );
        let tls = wire::connector(&self.root, &identity, &self.transport_token, &self.dial)?;
        Ok(ActiveIdentity { identity, tls })
    }

    /// 注册连接使用独立报名证书，设备身份仍由本地候选私钥生成 CSR
    pub async fn enroll(
        &self,
        token: String,
        certificate: &Path,
        private_key: &Path,
    ) -> Result<ActiveIdentity> {
        let bootstrap = Identity {
            chain: read_bootstrap_pem(certificate).await?,
            key: read_bootstrap_pem(private_key).await?,
            // 报名证书的有效期由注册入口在 TLS 握手中检查
            expires_at: 0,
        };
        let tls = wire::connector(&self.root, &bootstrap, &self.transport_token, &self.dial)?;
        self.issue_inner(None, Some(token), None, &tls).await
    }

    pub async fn rotate(
        &self,
        old: &ActiveIdentity,
        operation_id: Option<Uuid>,
    ) -> Result<ActiveIdentity> {
        self.issue_inner(Some(old), None, operation_id, &old.tls)
            .await
    }

    async fn issue_inner(
        &self,
        old: Option<&ActiveIdentity>,
        token: Option<String>,
        operation_id: Option<Uuid>,
        tls: &wire::ClientConnector,
    ) -> Result<ActiveIdentity> {
        fs::create_dir_all(&self.directory)?;
        let path = self.directory.join("pending.json");
        let pending = pending_identity(&path, old.map(|id| &id.identity), operation_id)?;
        let (route, request) = match token {
            Some(token) => (
                ENROLL,
                Request::Enroll {
                    token,
                    csr: pending.csr,
                },
            ),
            None if old.is_some() => (
                CONTROL,
                match operation_id {
                    Some(operation_id) => Request::RenewIdentity {
                        operation_id,
                        csr: pending.csr,
                    },
                    None => Request::Renew { csr: pending.csr },
                },
            ),
            None => bail!("缺少证书或注册授权"),
        };
        let mut socket = wire::connect(&self.endpoint, route, tls).await?;
        wire::send(&mut socket, &request).await?;
        let response = wire::receive(&mut socket).await?;
        let result = match response {
            Response::Certificate { chain, expires_at } => Identity {
                chain,
                key: pending.key,
                expires_at,
            },
            Response::Error { message } => bail!("{message}"),
            _ => bail!("签发响应无效"),
        };
        pki::verify_device(&self.root, &result)?;
        let tls = wire::connector(&self.root, &result, &self.transport_token, &self.dial)?;
        let staging = self
            .directory
            .join(format!("commit-{}.json", Uuid::new_v4()));
        pki::write_new(&staging, &serde_json::to_vec(&result)?)?;
        fs::rename(&staging, self.directory.join("current.json"))?;
        // 活动文件已提交，清理失败时由下次申请识别残留候选文件。
        let _ = fs::remove_file(path);
        Ok(ActiveIdentity {
            identity: result,
            tls,
        })
    }
}

async fn read_bootstrap_pem(path: &Path) -> Result<String> {
    const MAX_PEM: u64 = 64 * 1024;
    ensure!(
        tokio::fs::metadata(path).await?.is_file(),
        "报名证书与私钥必须为普通文件"
    );
    let file = tokio::fs::File::open(path)
        .await
        .context("打开报名证书或私钥")?;
    ensure!(
        file.metadata().await?.is_file(),
        "报名证书与私钥必须为普通文件"
    );
    let mut bytes = Vec::new();
    file.take(MAX_PEM + 1).read_to_end(&mut bytes).await?;
    ensure!(bytes.len() as u64 <= MAX_PEM, "报名证书或私钥超过 64 KiB");
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("报名证书与私钥须使用 PEM 文本"))
}

fn pending_identity(
    path: &Path,
    old: Option<&Identity>,
    operation_id: Option<Uuid>,
) -> Result<Pending> {
    match fs::read(path) {
        Ok(bytes) => {
            let pending: Pending = serde_json::from_slice(&bytes)?;
            if !old.is_some_and(|id| id.key == pending.key)
                && pending
                    .operation_id
                    .is_none_or(|id| Some(id) == operation_id)
            {
                return Ok(pending);
            }
            fs::remove_file(path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let (key, csr) = pki::make_csr(None)?;
    let pending = Pending {
        key,
        csr,
        operation_id,
    };
    let staging = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    pki::write_new(&staging, &serde_json::to_vec(&pending)?)?;
    fs::rename(staging, path)?;
    Ok(pending)
}
