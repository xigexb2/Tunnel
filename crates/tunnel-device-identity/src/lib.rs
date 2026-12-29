#![forbid(unsafe_code)]

//! 每次签发先保存候选私钥，收到证书后原子切换身份

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::{CONTROL, Request, Response};
use tunnel_transport as wire;
use uuid::Uuid;

pub use wire::device_key::{
    is_retryable_enrollment_error, normalize_endpoint as normalize_web_endpoint,
};
pub use wire::{DialConfig, TransportToken, UpstreamProxy, server_authority};

mod bootstrap;
mod deployment;
mod enrollment;
mod replacement;
mod store;
pub use deployment::DeploymentFiles;
pub use replacement::ReplacementIdentity;
use store::IdentityStore;

/// 绑定证书、私钥和本代的共享 TLS 配置。
pub struct ActiveIdentity {
    pub identity: Identity,
    pub tls: wire::ClientConnector,
    pub trust: Arc<str>,
}

/// 决定首次身份来自预置 PEM 文件还是已钉扎部署根的在线领证
#[derive(Clone, PartialEq, Eq)]
pub enum IdentitySource {
    Deployment(DeploymentFiles),
    EnrollmentRoot(String),
}

/// 设备身份初始化、控制连接和换证共用的配置
#[derive(Clone)]
pub struct Config {
    /// 向网关发起控制连接与续签请求的地址
    pub endpoint: String,
    /// 首次领证和口令刷新的直连 HTTP/3 地址
    pub web_endpoint: String,
    /// 永久客户端凭据，原生接入领取或刷新身份时使用
    pub client_key: String,
    pub source: IdentitySource,
    /// 单独配置时覆盖默认的 HTTP/3 领证入口信任锚
    pub web_ca: Option<String>,
    /// 落盘身份、候选申请和卷锁的共同目录
    pub directory: PathBuf,
    pub dial: DialConfig,
    pub control_heartbeat_secs: u16,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    key: String,
    csr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrollment_key_fingerprint: Option<String>,
    #[serde(default)]
    operation_id: Option<Uuid>,
    #[serde(default)]
    previous: Option<String>,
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
        let (trust, identity_ca) = match (&stored.tunnel_ca, &stored.identity_ca, &self.source) {
            (Some(trust), Some(signer), _) => (trust.as_str(), signer.as_str()),
            (None, None, IdentitySource::EnrollmentRoot(root)) => (root.as_str(), root.as_str()),
            _ => bail!("已保存客户端身份缺少 CA 证书"),
        };
        pki::verify_device(identity_ca, &stored.identity)?;
        let token = TransportToken::from_encoded(stored.transport_token.as_bytes())?;
        let tls = wire::connector(trust, &stored.identity, &token, &self.dial)?;
        Ok((tls, Arc::from(trust)))
    }

    /// 用当前身份新建认证连接并提交候选证书，服务端的激活确认发生在重连时
    pub async fn rotate(
        &self,
        old: &ActiveIdentity,
        operation_id: Option<Uuid>,
    ) -> Result<ActiveIdentity> {
        self.rotate_using(old, operation_id, None).await
    }

    /// 由已经认证的 MQTT 连接提供独立换证子流。
    pub async fn rotate_over(
        &self,
        old: &ActiveIdentity,
        operation_id: Option<Uuid>,
        socket: wire::Socket,
    ) -> Result<ActiveIdentity> {
        self.rotate_using(old, operation_id, Some(socket)).await
    }

    async fn rotate_using(
        &self,
        old: &ActiveIdentity,
        operation_id: Option<Uuid>,
        socket: Option<wire::Socket>,
    ) -> Result<ActiveIdentity> {
        let store = IdentityStore::lock(&self.directory)?;
        // 锁跨请求持有，确保同一身份目录内只有一份待提交的候选私钥
        let mut stored = IdentityStore::current(&self.directory)?.context("设备身份文件已丢失")?;
        // 同卷的新客户端可能已经换钥成功，旧进程不得通过轮换路径接管新身份。
        let credential = if socket.is_some() {
            b"mqtt".as_slice()
        } else {
            self.client_key.as_bytes()
        };
        anyhow::ensure!(
            stored.device_key_fingerprint == pki::fingerprint(credential),
            "本机设备登记凭据已更换，请检查客户端密钥并重启"
        );
        if socket.is_some() {
            // MQTT 换证沿用已协商的网关信任，包括本机刚切换的 Tunnel CA。
            stored.tunnel_ca = Some(old.trust.to_string());
        }
        if stored.identity.chain != old.identity.chain {
            // 同卷的其他进程可能已提交本次轮换，采用已落盘并通过验证的新证书。
            return self.activate(stored);
        }
        let pending = store.pending(&old.identity, operation_id)?;
        let request = match operation_id {
            Some(operation_id) => Request::RenewIdentity {
                operation_id,
                csr: pending.csr,
            },
            None => Request::Renew { csr: pending.csr },
        };
        let mut socket = match socket {
            Some(socket) => socket,
            None => {
                let endpoint = self.endpoint.clone();
                let tls = old.tls.clone();
                // 将握手签名移出控制循环的调用栈，轮换取消时一并取消连接任务。
                let mut connections = tokio::task::JoinSet::new();
                connections.spawn(async move { wire::connect(&endpoint, CONTROL, &tls).await });
                connections
                    .join_next()
                    .await
                    .context("缺少设备轮换连接任务")?
                    .context("设备轮换连接任务异常结束")??
            }
        };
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
        if stored.identity_ca.is_some() {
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
