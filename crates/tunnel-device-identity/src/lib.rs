#![forbid(unsafe_code)]

//! 每次签发先保存候选私钥，收到证书后原子切换身份

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::{CONTROL, Request, Response};
use tunnel_transport as wire;
use uuid::Uuid;

pub use wire::{DialConfig, TransportToken, UpstreamProxy};

mod bootstrap;
mod store;
use store::IdentityStore;

/// 绑定证书、私钥和本代的共享 TLS 配置。
pub struct ActiveIdentity {
    pub identity: Identity,
    pub tls: wire::ClientConnector,
}

/// 从进程环境或启动配置指定的文件读取登记密钥。
#[derive(Clone, PartialEq, Eq)]
pub enum ClientKeySource {
    Environment(String),
    File(PathBuf),
}

#[derive(Clone)]
pub struct Config {
    pub endpoint: String,
    pub client_key_endpoint: String,
    pub client_key: ClientKeySource,
    pub root: String,
    pub directory: PathBuf,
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
    #[serde(default)]
    device_key_fingerprint: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct StoredIdentity {
    #[serde(flatten)]
    identity: Identity,
    device_key_fingerprint: String,
    transport_token: String,
}

impl Config {
    fn activate(&self, stored: StoredIdentity) -> Result<ActiveIdentity> {
        let StoredIdentity {
            identity,
            transport_token,
            ..
        } = stored;
        ensure!(identity.expires_at > pki::now(), "设备证书已过期");
        let tls = self.connector(&identity, &transport_token)?;
        Ok(ActiveIdentity { identity, tls })
    }

    fn connector(
        &self,
        identity: &Identity,
        transport_token: &str,
    ) -> Result<wire::ClientConnector> {
        pki::verify_device(&self.root, identity)?;
        let token = TransportToken::from_encoded(transport_token.as_bytes())?;
        wire::connector(&self.root, identity, &token, &self.dial)
    }

    pub async fn rotate(
        &self,
        old: &ActiveIdentity,
        operation_id: Option<Uuid>,
    ) -> Result<ActiveIdentity> {
        let store = IdentityStore::lock(&self.directory)?;
        let mut stored = IdentityStore::current(&self.directory)?.context("设备身份文件已丢失")?;
        if stored.identity.chain != old.identity.chain {
            // 同卷的其他进程可能已提交本次轮换，采用已落盘并通过验证的新证书。
            return self.activate(stored);
        }
        let pending = store.pending(Some(&old.identity), operation_id, None)?;
        let request = match operation_id {
            Some(operation_id) => Request::RenewIdentity {
                operation_id,
                csr: pending.csr,
            },
            None => Request::Renew { csr: pending.csr },
        };
        let mut socket = wire::connect(&self.endpoint, CONTROL, &old.tls).await?;
        wire::send(&mut socket, &request).await?;
        let response = wire::receive(&mut socket).await?;
        stored.identity = match response {
            Response::Certificate { chain, expires_at } => Identity {
                chain,
                key: pending.key,
                expires_at,
            },
            Response::Error { message } => bail!("{message}"),
            _ => bail!("签发响应无效"),
        };
        self.install(&store, stored)
    }

    fn install(&self, store: &IdentityStore<'_>, stored: StoredIdentity) -> Result<ActiveIdentity> {
        let tls = self.connector(&stored.identity, &stored.transport_token)?;
        store.install(&stored)?;
        Ok(ActiveIdentity {
            identity: stored.identity,
            tls,
        })
    }
}
