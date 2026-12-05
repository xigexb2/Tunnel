//! 过期身份只接受同一设备、既有信任和网关授权确认后的本机替换。

use super::{ActiveIdentity, Config, IdentityStore, StoredIdentity};
use anyhow::{Context, Result, ensure};
use std::sync::Arc;
use tunnel_pki as pki;

/// 已验证文件材料和同一设备绑定的候选，等待网关确认后提交。
pub struct ReplacementIdentity {
    active: Arc<ActiveIdentity>,
    stored: StoredIdentity,
    previous_chain: String,
}

impl ReplacementIdentity {
    /// 提供候选身份用于控制连接预检。
    pub fn active(&self) -> Arc<ActiveIdentity> {
        self.active.clone()
    }
}

impl Config {
    /// 判断原样保留的已提交证书是否已经到期。
    pub fn saved_identity_expired(&self) -> Result<bool> {
        let Some(stored) = IdentityStore::current(&self.directory)? else {
            return Ok(false);
        };
        Ok(pki::device_certificate_expires_at(&stored.identity.chain)? <= pki::now())
    }

    /// 从本机部署配置准备同一设备的新身份，保留现有本机身份直至网关确认。
    pub async fn prepare_replacement(
        &self,
        previous: Option<&ActiveIdentity>,
        mqtt: bool,
    ) -> Result<ReplacementIdentity> {
        let original = IdentityStore::current(&self.directory)?.context("设备身份文件已丢失")?;
        ensure!(
            previous.is_none_or(|previous| original.identity.chain == previous.identity.chain)
                && pki::device_certificate_expires_at(&original.identity.chain)? <= pki::now(),
            "设备当前身份尚未过期或已发生变化"
        );
        let fingerprint = pki::fingerprint(if mqtt {
            b"mqtt"
        } else {
            self.client_key.as_bytes()
        });
        ensure!(
            original.device_key_fingerprint == fingerprint,
            "替换身份必须保持原设备登记凭据和接入方式"
        );
        let (identity, issuer) = self.deployment_files()?.load()?;
        ensure!(
            pki::same_device_certificate_subject(&original.identity.chain, &identity.chain)?,
            "替换证书必须属于同一设备"
        );
        let trust = match previous {
            Some(previous) => previous.trust.clone(),
            None => match original.tunnel_ca.as_deref() {
                Some(tunnel_ca) => Arc::from(tunnel_ca),
                None => Arc::from(pki::renewal_signer(&original.identity.chain)?),
            },
        };
        pki::verify_device(&trust, &identity).context("替换证书不属于当前设备信任链")?;
        let mut stored = StoredIdentity {
            identity,
            device_key_fingerprint: fingerprint,
            transport_token: pki::random_secret(),
            tunnel_ca: Some(issuer.clone()),
            identity_ca: Some(issuer),
        };
        if !mqtt {
            self.refresh_stored(&mut stored).await?;
        }
        let (tls, trust) = self.connector(&stored)?;
        Ok(ReplacementIdentity {
            active: Arc::new(ActiveIdentity {
                identity: pki::Identity {
                    chain: stored.identity.chain.clone(),
                    key: stored.identity.key.clone(),
                    expires_at: stored.identity.expires_at,
                },
                tls,
                trust,
            }),
            stored,
            previous_chain: original.identity.chain,
        })
    }

    /// 在网关通过候选身份的双向认证后，以原证书为比较条件提交本机身份。
    pub fn commit_replacement(&self, replacement: ReplacementIdentity) -> Result<()> {
        let store = IdentityStore::lock(&self.directory)?;
        let original = IdentityStore::current(&self.directory)?.context("设备身份文件已丢失")?;
        ensure!(
            original.identity.chain == replacement.previous_chain,
            "设备身份已由另一个操作切换"
        );
        store.install(&replacement.stored)
    }
}
