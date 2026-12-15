//! 首次签发或验证部署证书，再原子保存本地身份与传输口令。

use super::deployment::check_tunnel_ca;
use super::{
    ActiveIdentity, Config, DeploymentFiles, IdentitySource, IdentityStore, StoredIdentity,
};
use anyhow::{Context, Result, bail, ensure};
use std::{borrow::Cow, time::Duration};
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
        if let Some(record) = store.load_current()? {
            let stored = record.value;
            verify_key(&stored, &fingerprint)?;
            if let IdentitySource::EnrollmentRoot(root) = &self.source
                && stored.identity.expires_at <= pki::now()
            {
                // 首次领证可能已落盘，但控制连接在证书到期前始终未能确认。
                return self
                    .enroll_with_root(&store, root, fingerprint, Some(&stored.identity.key))
                    .await;
            }
            let active = self.activate(stored)?;
            store.upgrade(record.replacement)?;
            return Ok(active);
        }
        if let IdentitySource::EnrollmentRoot(root) = &self.source {
            return self.enroll_with_root(&store, root, fingerprint, None).await;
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

    async fn enroll_with_root(
        &self,
        store: &IdentityStore<'_>,
        root: &str,
        fingerprint: String,
        previous_key: Option<&str>,
    ) -> Result<ActiveIdentity> {
        let mut pending = store.pending_enrollment(&fingerprint, previous_key)?;
        // 单独配置的网关 CA 只用于 HTTP/3，收到的设备证书仍按部署根验证。
        let gateway_root = self.web_ca.as_deref().unwrap_or(root);
        let mut replaced = false;
        let (response, key) = loop {
            let request = Request {
                device_key: self.client_key.clone(),
                csr: pending.csr,
                refresh_only: false,
                include_tunnel_ca: false,
            };
            let response = wire::device_key::issue(
                &self.web_endpoint,
                Some(gateway_root),
                &self.dial,
                &request,
            )
            .await?;
            if replaced || !matches!(response, Response::InitialCandidateExpired) {
                break (response, pending.key);
            }
            // 仅按已认证服务端确认的过期状态换钥，连接故障继续复用当前候选。
            pending = store.new_pending_enrollment(&fingerprint)?;
            replaced = true;
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        let Response::Issued {
            chain,
            expires_at,
            transport_token,
            ..
        } = response
        else {
            bail!("服务端拒绝首次签发设备证书")
        };
        // 根锚模式验证收到的完整证书链，后续续签继续以本地根 CA 为信任锚。
        let stored = StoredIdentity {
            identity: Identity {
                chain,
                key,
                expires_at,
            },
            device_key_fingerprint: fingerprint,
            transport_token,
            tunnel_ca: None,
            identity_ca: None,
        };
        self.install(store, stored)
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
            bail!("服务器拒绝更新设备传输口令")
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
