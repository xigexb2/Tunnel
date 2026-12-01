#![forbid(unsafe_code)]

//! 每次签发先保存候选私钥，收到证书后原子切换身份

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::AsyncReadExt;
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::{CONTROL, ENROLL, Request, Response};
use tunnel_transport as wire;
use uuid::Uuid;

pub use wire::{DialConfig, TransportToken, UpstreamProxy};

mod store;
use store::IdentityStore;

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
    pub control_heartbeat_secs: u16,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    key: String,
    csr: String,
    #[serde(default)]
    operation_id: Option<Uuid>,
    #[serde(default)]
    previous: Option<String>,
}

impl Config {
    pub fn load(&self) -> Result<ActiveIdentity> {
        let identity = IdentityStore::current(&self.directory)?.context("缺少已注册设备身份")?;
        self.activate(identity)
    }

    fn activate(&self, identity: Identity) -> Result<ActiveIdentity> {
        ensure!(
            identity.expires_at > pki::now(),
            "设备证书已过期，请重新取得注册授权"
        );
        pki::verify_device(&self.root, &identity)?;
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
        let store = IdentityStore::lock(&self.directory)?;
        let current = IdentityStore::current(&self.directory)?;
        if let Some(old) = old {
            let current = current.context("设备身份文件已丢失，请重新取得注册授权")?;
            if current.chain != old.identity.chain {
                // 同卷的其他进程可能已提交本次轮换，采用已落盘并通过验证的新证书。
                return self.activate(current);
            }
        } else {
            ensure!(current.is_none(), "目录已有设备身份");
        }
        let old_identity = old.map(|id| &id.identity);
        let pending = store.pending(old_identity, operation_id)?;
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
        let active = self.activate(result)?;
        store.install(&active.identity)?;
        Ok(active)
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
