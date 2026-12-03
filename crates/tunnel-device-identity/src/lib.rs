#![forbid(unsafe_code)]

//! 每次签发先保存候选私钥，收到证书后原子切换身份

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::{CONTROL, Request, Response};
use tunnel_transport as wire;
use uuid::Uuid;

pub use wire::device_key::validate_endpoint as validate_client_key_endpoint;
pub use wire::{DialConfig, TransportToken, UpstreamProxy};

mod bootstrap;
mod store;
use store::IdentityStore;

/// 绑定证书、私钥和本代的共享 TLS 配置。
pub struct ActiveIdentity {
    pub identity: Identity,
    pub tls: wire::ClientConnector,
    pub trust: Arc<str>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum IdentitySource {
    DeploymentBundle(PathBuf),
    LegacyRoot(String),
}

#[derive(Clone)]
pub struct Config {
    pub endpoint: String,
    pub client_key_endpoint: String,
    pub client_key: String,
    pub source: IdentitySource,
    pub web_ca: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tunnel_ca: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_ca: Option<String>,
}

impl Config {
    fn activate(&self, stored: StoredIdentity) -> Result<ActiveIdentity> {
        let (tls, trust) = self.connector(&stored)?;
        Ok(ActiveIdentity {
            identity: stored.identity,
            tls,
            trust,
        })
    }

    fn connector(&self, stored: &StoredIdentity) -> Result<(wire::ClientConnector, Arc<str>)> {
        let (trust, identity_ca) = match &self.source {
            IdentitySource::LegacyRoot(root) => (root.as_str(), root.as_str()),
            IdentitySource::DeploymentBundle(_) => (
                stored.tunnel_ca.as_deref().context("缺少 Tunnel CA 证书")?,
                stored
                    .identity_ca
                    .as_deref()
                    .context("缺少客户端证书签发者")?,
            ),
        };
        pki::verify_device(identity_ca, &stored.identity)?;
        let token = TransportToken::from_encoded(stored.transport_token.as_bytes())?;
        let tls = wire::connector(trust, &stored.identity, &token, &self.dial)?;
        Ok((tls, Arc::from(trust)))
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
        if let IdentitySource::DeploymentBundle(_) = &self.source {
            // 网关更换 Tunnel CA 后，重复请求仍可能返回上一代签发的候选证书。
            stored.identity_ca = Some(pki::renewal_signer(&stored.identity.chain)?);
        }
        self.install(&store, stored)
    }

    fn install(&self, store: &IdentityStore<'_>, stored: StoredIdentity) -> Result<ActiveIdentity> {
        let (tls, trust) = self.connector(&stored)?;
        store.install(&stored)?;
        Ok(ActiveIdentity {
            identity: stored.identity,
            tls,
            trust,
        })
    }
}
