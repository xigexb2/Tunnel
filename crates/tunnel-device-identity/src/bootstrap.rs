//! 首次用部署证书证明持有私钥，再原子保存本地身份与传输口令。

use super::deployment::check_tunnel_ca;
use super::{
    ActiveIdentity, Config, DeploymentFiles, IdentitySource, IdentityStore, StoredIdentity,
};
use anyhow::{Context, Result, bail, ensure};
use std::borrow::Cow;
use tunnel_pki as pki;
use tunnel_protocol::device_key::{Request, Response, valid_client_key};
use tunnel_transport as wire;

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
                self.deployment_files()?.load()?;
                Ok(None)
            }
        }
    }

    /// 恢复已提交身份，或使用部署证书和私钥取得首个传输口令。
    pub async fn ensure_identity(&self) -> Result<ActiveIdentity> {
        check_client_key(&self.client_key)?;
        let fingerprint = pki::fingerprint(self.client_key.as_bytes());
        let store = IdentityStore::lock(&self.directory)?;
        let current = IdentityStore::current(&self.directory)?;
        if let Some(stored) = current {
            verify_key(&stored, &fingerprint)?;
            return self.activate(stored);
        }
        let (identity, tunnel_ca) = self.deployment_files()?.load()?;
        let mut stored = StoredIdentity {
            identity,
            device_key_fingerprint: fingerprint,
            transport_token: String::new(),
            tunnel_ca: None,
            identity_ca: Some(tunnel_ca),
        };
        self.refresh_stored(&mut stored).await?;
        self.install(&store, stored)
    }

    /// MQTT 接入使用已经下载的客户端证书，本地校验无需连接签发入口。
    pub fn verify_mqtt_identity(&self) -> Result<Option<ActiveIdentity>> {
        match IdentityStore::current(&self.directory)? {
            Some(stored) => self.activate_mqtt(stored).map(Some),
            None => {
                self.deployment_files()?.load()?;
                Ok(None)
            }
        }
    }

    /// 使用证书和私钥完成离线初始化，认证由 MQTT 通道内的双向 TLS 完成。
    pub fn ensure_mqtt_identity(&self) -> Result<ActiveIdentity> {
        let store = IdentityStore::lock(&self.directory)?;
        if let Some(stored) = IdentityStore::current(&self.directory)? {
            return self.activate_mqtt(stored);
        }
        let (identity, tunnel_ca) = self.deployment_files()?.load()?;
        self.install(
            &store,
            StoredIdentity {
                identity,
                device_key_fingerprint: pki::fingerprint(b"mqtt"),
                // 本地连接器字段沿用现有格式。该随机占位值不会发往 MQTT 网关。
                transport_token: pki::random_secret(),
                tunnel_ca: Some(tunnel_ca.clone()),
                identity_ca: Some(tunnel_ca),
            },
        )
    }

    fn activate_mqtt(&self, mut stored: StoredIdentity) -> Result<ActiveIdentity> {
        if let Some(tunnel_ca) = self.deployment_files()?.configured_tunnel_ca()? {
            // 本机配置可提前更新网关信任，设备证书仍由原签发者验证。
            stored.tunnel_ca = Some(tunnel_ca);
        }
        self.activate(stored)
    }

    fn deployment_files(&self) -> Result<&DeploymentFiles> {
        match &self.source {
            IdentitySource::Deployment(files) => Ok(files),
            IdentitySource::LegacyRoot(_) => {
                bail!("首次启动需要客户端 PEM 证书链、私钥和 Tunnel CA")
            }
        }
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

    fn web_root<'a>(&'a self, stored: &'a StoredIdentity) -> Result<Cow<'a, str>> {
        if let Some(root) = &self.web_ca {
            return Ok(Cow::Borrowed(root));
        }
        match &self.source {
            IdentitySource::LegacyRoot(root) => Ok(Cow::Borrowed(root)),
            IdentitySource::Deployment(files) => {
                let tunnel_ca = stored
                    .tunnel_ca
                    .as_deref()
                    .or(stored.identity_ca.as_deref())
                    .context("HTTP/3 设备领证缺少用于验证网关证书的 CA")?;
                // 保留已验证的信任，同时接受管理员补发的 Tunnel CA 以完成换代。
                match files.configured_tunnel_ca()? {
                    Some(configured) if configured != tunnel_ca => {
                        Ok(Cow::Owned(format!("{tunnel_ca}\n{configured}")))
                    }
                    _ => Ok(Cow::Borrowed(tunnel_ca)),
                }
            }
        }
    }

    async fn refresh_stored(&self, stored: &mut StoredIdentity) -> Result<bool> {
        let (_, csr) = pki::make_csr(Some(&stored.identity.key))?;
        let include_tunnel_ca = stored.identity_ca.is_some();
        let request = Request {
            device_key: self.client_key.clone(),
            csr,
            refresh_only: true,
            include_tunnel_ca,
        };
        let web_root = self.web_root(stored)?;
        let response = wire::device_key::issue(
            &self.web_endpoint,
            Some(web_root.as_ref()),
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
            expires_at == stored.identity.expires_at,
            "传输口令响应与本机证书不匹配"
        );
        if chain != stored.identity.chain {
            ensure!(
                pki::certificates(&chain)? == pki::certificates(&stored.identity.chain)?,
                "传输口令响应与本机证书不匹配"
            );
        }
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
