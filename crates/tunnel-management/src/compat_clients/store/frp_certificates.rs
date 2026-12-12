//! 托管 FRP 客户端签发 CA，按设备生成、导入、交付和吊销实例证书。
//!
//! author: xigexb
//! data: 2026-12-12T13:34:45+08:00
//! since: 0.0.2

use super::CompatClients;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use tokio::sync::Semaphore;
use tunnel_pki::frp_client;
use tunnel_storage::DeviceKeyCipher;
use uuid::Uuid;
use zeroize::Zeroizing;

const AUTHORITY_NAMESPACE: &str = "frp_certificate_authority";
const AUTHORITY_KEY: &str = "issuer";
static ISSUE_SLOTS: Semaphore = Semaphore::const_new(8);

#[derive(Debug)]
pub(in crate::compat_clients) struct InvalidFrpClientCertificate;

impl fmt::Display for InvalidFrpClientCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FRP 客户端证书链或私钥无效")
    }
}

impl std::error::Error for InvalidFrpClientCertificate {}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Material {
    chain: String,
    private_key: Zeroizing<String>,
}

impl Material {
    fn seal(&self, cipher: &DeviceKeyCipher, binding: &str) -> Result<Vec<u8>> {
        let bytes = Zeroizing::new(serde_json::to_vec(self)?);
        cipher.seal_frp_material(binding, &bytes)
    }

    fn open(cipher: &DeviceKeyCipher, binding: &str, sealed: &[u8]) -> Result<Self> {
        let bytes = cipher.open_frp_material(binding, sealed)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

impl CompatClients {
    /// TLS 监听器只接收托管 CA 的公开证书。并发初始化共享数据库首个成功写入的 CA。
    pub async fn frp_managed_ca(&self) -> Result<String> {
        Ok(self.frp_issuer().await?.chain)
    }

    async fn frp_issuer(&self) -> Result<Material> {
        let db = &self.0.state.db;
        let sealed = match db.runtime_value(AUTHORITY_NAMESPACE, AUTHORITY_KEY).await? {
            Some(bytes) => bytes,
            None => {
                let cipher = self.0.cipher.clone();
                let permit = ISSUE_SLOTS.try_acquire()?;
                let proposed = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let (chain, private_key) = frp_client::generate_authority()?;
                    Material { chain, private_key }.seal(&cipher, AUTHORITY_KEY)
                })
                .await??;
                db.runtime_value_or_initialize(AUTHORITY_NAMESPACE, AUTHORITY_KEY, &proposed)
                    .await?
            }
        };
        Material::open(&self.0.cipher, AUTHORITY_KEY, &sealed)
    }

    /// 登录时按客户端 ID 查询当前受信指纹，吊销后立即归空。
    pub async fn frp_client_fingerprint(&self, id: Uuid) -> Result<Option<String>> {
        Ok(self
            .0
            .state
            .db
            .frp_certificate_head(id)
            .await?
            .filter(|fingerprint| !fingerprint.is_empty()))
    }

    /// 已获交付权限的调用方可以下载当前证书及绑定到该设备的私钥。
    pub async fn frp_client_material(
        &self,
        id: Uuid,
    ) -> Result<Option<(String, Zeroizing<String>)>> {
        let Some((fingerprint, sealed)) = self.0.state.db.frp_certificate_package(id).await? else {
            return Ok(None);
        };
        let material = Material::open(&self.0.cipher, &format!("{id}/{fingerprint}"), &sealed)?;
        Ok(Some((material.chain, material.private_key)))
    }

    /// 初次部署时签发；并发重试读取已提交的证书，显式吊销的实例由管理员重新签发。
    pub async fn ensure_frp_client_certificate(&self, id: Uuid) -> Result<bool> {
        if let Some(fingerprint) = self.0.state.db.frp_certificate_head(id).await? {
            return Ok(!fingerprint.is_empty());
        }
        if self
            .install_frp_certificate(id, None, None)
            .await?
            .is_some()
        {
            return Ok(true);
        }
        Ok(self.frp_client_fingerprint(id).await?.is_some())
    }

    /// 按表单打开时的指纹检查并发更新，允许管理员显式恢复已吊销实例。
    pub async fn replace_frp_client_certificate(
        &self,
        id: Uuid,
        expected: Option<&str>,
        import: Option<(String, Zeroizing<String>)>,
    ) -> Result<Option<String>> {
        let previous = self.0.state.db.frp_certificate_head(id).await?;
        if previous.as_deref().filter(|value| !value.is_empty()) != expected {
            return Ok(None);
        }
        self.install_frp_certificate(id, previous, import).await
    }

    async fn install_frp_certificate(
        &self,
        id: Uuid,
        previous: Option<String>,
        import: Option<(String, Zeroizing<String>)>,
    ) -> Result<Option<String>> {
        let authority = self.frp_issuer().await?;
        let mut roots = authority.chain.clone();
        if import.is_some() {
            let (frp, _) = self.load().await?;
            if let Some(external) = frp.tls_trusted_ca_pem {
                roots.push('\n');
                roots.push_str(&external);
            }
        }
        let cipher = self.0.cipher.clone();
        let permit = ISSUE_SLOTS.try_acquire()?;
        let (fingerprint, sealed) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let (material, fingerprint) = match import {
                Some((chain, private_key)) => {
                    let fingerprint = frp_client::validate(&chain, &private_key, &roots)
                        .context(InvalidFrpClientCertificate)?;
                    let chain = tunnel_pki::public_certificate_pem(&chain)
                        .context(InvalidFrpClientCertificate)?;
                    (Material { chain, private_key }, fingerprint)
                }
                None => {
                    let (chain, private_key) = frp_client::issue(
                        &authority.chain,
                        &authority.private_key,
                        &id.to_string(),
                    )?;
                    let fingerprint = frp_client::validate(&chain, &private_key, &roots)?;
                    (Material { chain, private_key }, fingerprint)
                }
            };
            let sealed = material.seal(&cipher, &format!("{id}/{fingerprint}"))?;
            Ok::<_, anyhow::Error>((fingerprint, sealed))
        })
        .await??;
        // 一旦进入提交阶段，即使调用方断开，也要完成变更并关闭该实例先前的连接。
        let state = self.0.state.clone();
        tokio::spawn(async move {
            let changed = state
                .db
                .set_frp_client_certificate(id, previous.as_deref(), Some((&fingerprint, &sealed)))
                .await?;
            if changed && previous.as_deref().is_some_and(|old| !old.is_empty()) {
                state.stop_device(&id.to_string()).await;
            }
            Ok(changed.then_some(fingerprint))
        })
        .await?
    }

    /// 撤销证书时清除可下载的私钥，并在持久化后中止该实例的运行会话。
    pub async fn revoke_frp_client_certificate(&self, id: Uuid, expected: &str) -> Result<bool> {
        if expected.is_empty() {
            return Ok(false);
        }
        let state = self.0.state.clone();
        let expected = expected.to_owned();
        tokio::spawn(async move {
            let changed = state
                .db
                .set_frp_client_certificate(id, Some(&expected), None)
                .await?;
            if changed {
                state.stop_device(&id.to_string()).await;
            }
            Ok(changed)
        })
        .await?
    }
}
