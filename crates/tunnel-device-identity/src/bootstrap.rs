//! 首次签发或验证部署证书，再原子保存本地身份与传输口令。

use super::deployment::check_tunnel_ca;
use super::enrollment::RefreshRejected;
use super::{
    ActiveIdentity, Config, DeploymentFiles, IdentitySource, IdentityStore, StoredIdentity,
};
use anyhow::{Context, Result, bail, ensure};
use std::borrow::Cow;
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::device_key::{Request, Response, valid_client_key};
use tunnel_transport as wire;

impl Config {
    /// 离线检查已保存的身份或首次签发材料，未初始化时返回 `None`
    pub async fn verify(&self) -> Result<Option<ActiveIdentity>> {
        check_client_key(&self.client_key)?;
        match IdentityStore::current(&self.directory)? {
            Some(stored) => {
                verify_key(&stored, &pki::fingerprint(self.client_key.as_bytes()))?;
                self.activate(stored).map(Some)
            }
            None => {
                match &self.source {
                    IdentitySource::Deployment(files) => {
                        files.load()?;
                    }
                    IdentitySource::EnrollmentRoot(root) => {
                        pki::pqc_roots(root).context("验证首次领证的 PQC 根 CA")?;
                    }
                }
                Ok(None)
            }
        }
    }

    /// 恢复已提交身份，或通过 HTTP/3 领取首次设备身份和传输口令
    ///
    /// 领证失败或中断时保留已写入的候选私钥，以便重试同一个申请
    pub async fn ensure_identity(&self) -> Result<ActiveIdentity> {
        check_client_key(&self.client_key)?;
        let fingerprint = pki::fingerprint(self.client_key.as_bytes());
        let store = IdentityStore::lock(&self.directory)?;
        if let IdentitySource::EnrollmentRoot(root) = &self.source {
            return self.ensure_root_identity(&store, root, &fingerprint).await;
        }
        if let Some(record) = store.load_current()? {
            verify_key(&record.value, &fingerprint)?;
            let active = self.activate(record.value)?;
            store.upgrade(record.replacement)?;
            return Ok(active);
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
        if let Some(record) = store.load_current()? {
            let active = self.activate_mqtt(record.value)?;
            store.upgrade(record.replacement)?;
            return Ok(active);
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
        ensure!(
            stored.device_key_fingerprint == pki::fingerprint(b"mqtt"),
            "已保存的设备身份使用其他接入方式，请为 MQTT 指定独立身份目录"
        );
        if let Some(tunnel_ca) = self.deployment_files()?.configured_tunnel_ca()? {
            // 本机配置可提前更新网关信任，设备证书仍由原签发者验证。
            stored.tunnel_ca = Some(tunnel_ca);
        }
        self.activate(stored)
    }

    pub(super) fn deployment_files(&self) -> Result<&DeploymentFiles> {
        match &self.source {
            IdentitySource::Deployment(files) => Ok(files),
            IdentitySource::EnrollmentRoot(_) => {
                bail!("当前接入方式需要客户端 PEM 证书链、私钥和 Tunnel CA")
            }
        }
    }

    /// 凭当前证书的本机私钥取回传输口令，保留证书代次及待确认的换证申请
    ///
    /// 当前连接器的口令和信任均未变化时返回 `None`
    pub async fn refresh_transport_token(
        &self,
        active: &ActiveIdentity,
    ) -> Result<Option<ActiveIdentity>> {
        self.refresh_or_reenroll(active, false).await
    }

    /// 仅在受信任的签发端明确拒绝本机证书时允许重新登记，连接故障仍走原退避路径。
    pub async fn refresh_or_reenroll(
        &self,
        active: &ActiveIdentity,
        allow_reenrollment: bool,
    ) -> Result<Option<ActiveIdentity>> {
        check_client_key(&self.client_key)?;
        let store = IdentityStore::lock(&self.directory)?;
        let fingerprint = pki::fingerprint(self.client_key.as_bytes());
        let online = matches!(self.source, IdentitySource::EnrollmentRoot(_));
        let saved = if online {
            store.root_current()?.map(|record| record.value)
        } else {
            IdentityStore::current(&self.directory)?
        };
        let mut stored = if let Some(saved) = saved {
            verify_key(&saved, &fingerprint)?;
            if saved.identity.chain != active.identity.chain {
                match self.activate(saved) {
                    Err(_) if online => None,
                    result => return result.map(Some),
                }
            } else if !online
                || (saved.identity.key == active.identity.key
                    && saved.identity.expires_at == active.identity.expires_at
                    && saved.tunnel_ca.is_none()
                    && saved.identity_ca.is_none())
            {
                Some(saved)
            } else {
                None
            }
        } else {
            None
        };
        if online && stored.is_none() {
            // 文件丢失或被损坏时，先用内存中已验证的私钥向网关确认，避免网络故障换证。
            stored = Some(StoredIdentity {
                identity: Identity {
                    chain: active.identity.chain.clone(),
                    key: active.identity.key.clone(),
                    expires_at: active.identity.expires_at,
                },
                device_key_fingerprint: fingerprint,
                transport_token: String::new(),
                tunnel_ca: None,
                identity_ca: None,
            });
        }
        let mut stored = stored.context("设备身份文件已丢失")?;
        let updated = match self.refresh_stored(&mut stored).await {
            Err(error) if allow_reenrollment && error.is::<RefreshRejected>() => {
                let IdentitySource::EnrollmentRoot(root) = &self.source else {
                    return Err(error);
                };
                return self
                    .enroll_with_root(
                        &store,
                        root,
                        &stored.device_key_fingerprint,
                        Some(&stored.identity.key),
                    )
                    .await
                    .map(Some);
            }
            result => result?,
        };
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
            IdentitySource::EnrollmentRoot(root) => Ok(Cow::Borrowed(root)),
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

    pub(super) async fn refresh_stored(&self, stored: &mut StoredIdentity) -> Result<bool> {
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
            return Err(anyhow::Error::new(RefreshRejected));
        };
        ensure!(
            expires_at == stored.identity.expires_at,
            "传输口令响应与本机证书不匹配"
        );
        // 同一证书链允许不同的 PEM 排版，按 DER 比较消除文本格式差异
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
        "客户端密钥与已保存身份不匹配，请使用新密钥和 root.pem 重启客户端重新登记，或使用对应的部署包和独立身份目录"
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
