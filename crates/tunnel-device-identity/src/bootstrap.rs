//! 从客户端 key 签发本地证书，再原子保存证书、私钥及传输口令。

use super::{ActiveIdentity, Config, IdentitySource, IdentityStore, StoredIdentity, store};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::path::Path;
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::device_key::{Request, Response, valid_client_key};
use tunnel_transport as wire;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentBundle {
    chain: String,
    key: String,
    expires_at: i64,
    tunnel_ca: String,
}

impl DeploymentBundle {
    fn load(path: &Path) -> Result<(Identity, String)> {
        let bundle: Self = store::read_json(path, true)?
            .with_context(|| format!("找不到客户端证书包 {}", path.display()))?;
        check_tunnel_ca(&bundle.tunnel_ca)?;
        let identity = Identity {
            chain: bundle.chain,
            key: bundle.key,
            expires_at: bundle.expires_at,
        };
        pki::verify_device(&bundle.tunnel_ca, &identity)?;
        Ok((identity, bundle.tunnel_ca))
    }
}

impl Config {
    /// 离线验证签发材料。首次启动前，本机可以暂无身份文件。
    pub async fn verify(&self) -> Result<Option<ActiveIdentity>> {
        check_client_key(&self.client_key)?;
        match IdentityStore::current(&self.directory)? {
            Some(stored) => {
                verify_key(&stored, &pki::fingerprint(self.client_key.as_bytes()))?;
                self.activate(stored).map(Some)
            }
            None => {
                match &self.source {
                    IdentitySource::DeploymentBundle(path) => {
                        DeploymentBundle::load(path)?;
                    }
                    IdentitySource::LegacyRoot(root) => {
                        pki::client_tls(root, None)?;
                    }
                }
                Ok(None)
            }
        }
    }

    /// 恢复当前身份或使用新的本地私钥签发设备证书。
    pub async fn ensure_identity(&self) -> Result<ActiveIdentity> {
        check_client_key(&self.client_key)?;
        let fingerprint = pki::fingerprint(self.client_key.as_bytes());
        let store = IdentityStore::lock(&self.directory)?;
        let current = IdentityStore::current(&self.directory)?;
        if let Some(stored) = current {
            verify_key(&stored, &fingerprint)?;
            return self.activate(stored);
        }
        if let IdentitySource::DeploymentBundle(path) = &self.source {
            let (identity, tunnel_ca) = DeploymentBundle::load(path)?;
            let mut stored = StoredIdentity {
                identity,
                device_key_fingerprint: fingerprint,
                transport_token: String::new(),
                tunnel_ca: None,
                identity_ca: Some(tunnel_ca),
            };
            self.refresh_stored(&mut stored).await?;
            return self.install(&store, stored);
        }
        // 候选私钥和 CSR 在拨号前落盘，重试时可获取同一次签发结果。
        let pending = store.pending(None, None, Some(&fingerprint))?;
        let request = Request {
            device_key: self.client_key.clone(),
            csr: pending.csr,
            refresh_only: false,
            include_tunnel_ca: false,
        };
        let response = wire::device_key::issue(
            &self.client_key_endpoint,
            self.web_root(),
            &self.dial,
            &request,
        )
        .await?;
        let Response::Issued {
            chain,
            expires_at,
            transport_token,
            ..
        } = response
        else {
            bail!("服务器拒绝客户端 key 签发申请")
        };
        self.install(
            &store,
            StoredIdentity {
                identity: Identity {
                    chain,
                    key: pending.key,
                    expires_at,
                },
                device_key_fingerprint: fingerprint,
                transport_token,
                tunnel_ca: None,
                identity_ca: None,
            },
        )
    }

    /// 凭当前证书的本机私钥取回传输口令，保留证书代次及待确认的换证申请。
    pub async fn refresh_transport_token(
        &self,
        active: &ActiveIdentity,
    ) -> Result<Option<ActiveIdentity>> {
        check_client_key(&self.client_key)?;
        let store = IdentityStore::lock(&self.directory)?;
        let mut stored = IdentityStore::current(&self.directory)?.context("设备身份文件已丢失")?;
        verify_key(&stored, &pki::fingerprint(self.client_key.as_bytes()))?;
        if stored.identity.chain != active.identity.chain {
            return self.activate(stored).map(Some);
        }
        let updated = self.refresh_stored(&mut stored).await?;
        if updated {
            self.connector(&stored)?;
            store.replace_current(&stored)?;
        }
        let token = wire::TransportToken::from_encoded(stored.transport_token.as_bytes())?;
        let trust_changed = stored
            .tunnel_ca
            .as_deref()
            .is_some_and(|certificate| certificate != active.trust.as_ref());
        if !trust_changed && active.tls.uses_transport_token(&token) {
            return Ok(None);
        }
        self.activate(stored).map(Some)
    }

    fn web_root(&self) -> Option<&str> {
        self.web_ca.as_deref().or(match &self.source {
            IdentitySource::LegacyRoot(root) => Some(root),
            IdentitySource::DeploymentBundle(_) => None,
        })
    }

    async fn refresh_stored(&self, stored: &mut StoredIdentity) -> Result<bool> {
        let (_, csr) = pki::make_csr(Some(&stored.identity.key))?;
        let include_tunnel_ca = matches!(&self.source, IdentitySource::DeploymentBundle(_));
        let request = Request {
            device_key: self.client_key.clone(),
            csr,
            refresh_only: true,
            include_tunnel_ca,
        };
        let response = wire::device_key::issue(
            &self.client_key_endpoint,
            self.web_root(),
            &self.dial,
            &request,
        )
        .await?;
        let Response::Issued {
            chain,
            expires_at,
            transport_token,
            tunnel_ca,
        } = response
        else {
            bail!("服务器拒绝更新设备传输口令")
        };
        ensure!(
            chain == stored.identity.chain && expires_at == stored.identity.expires_at,
            "传输口令响应与本机证书不匹配"
        );
        wire::TransportToken::from_encoded(transport_token.as_bytes())?;
        if include_tunnel_ca {
            check_tunnel_ca(
                tunnel_ca
                    .as_deref()
                    .context("服务端未返回当前 Tunnel CA 证书")?,
            )?;
        }
        let updated = stored.transport_token != transport_token || stored.tunnel_ca != tunnel_ca;
        stored.transport_token = transport_token;
        stored.tunnel_ca = tunnel_ca;
        Ok(updated)
    }
}

fn check_tunnel_ca(pem: &str) -> Result<()> {
    let certificates = pki::certificates(pem)?;
    let [certificate] = certificates.as_slice() else {
        bail!("证书包须包含一张 Tunnel CA 证书");
    };
    pki::verify_p2p_anchor(pem, certificate.as_ref()).context("验证 Tunnel CA 证书")
}

fn verify_key(stored: &StoredIdentity, fingerprint: &str) -> Result<()> {
    ensure!(
        stored.device_key_fingerprint == fingerprint,
        "客户端 key 与已保存身份不匹配，请为新的客户端 key 指定独立身份目录"
    );
    Ok(())
}

fn check_client_key(value: &str) -> Result<()> {
    ensure!(
        valid_client_key(value),
        "客户端密钥格式无效，新签发的密钥为 64 个小写十六进制字符"
    );
    Ok(())
}
