//! 根证书模式以登记密钥为恢复凭据，旧身份不参与新的持钥证明。

use super::{ActiveIdentity, Config, IdentityStore, Pending, StoredIdentity};
use anyhow::{Context, Result, ensure};
use std::{fmt, time::Duration};
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::device_key::{Request, Response};
use tunnel_transport as wire;

/// 仅标记受信任服务端给出的拒绝，避免把网络或协议异常当作设备失效。
#[derive(Debug)]
pub(super) struct RefreshRejected;

impl fmt::Display for RefreshRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("服务器拒绝更新设备传输口令")
    }
}

impl std::error::Error for RefreshRejected {}

impl Config {
    /// 优先使用当前根能验证的设备身份。旧密钥、失效证书及损坏口令均走首次登记流程。
    pub(super) async fn ensure_root_identity(
        &self,
        store: &IdentityStore<'_>,
        root: &str,
        fingerprint: &str,
    ) -> Result<ActiveIdentity> {
        let Some(record) = store.root_current()? else {
            return self.enroll_with_root(store, root, fingerprint, None).await;
        };
        let stored = record.value;
        ensure!(
            stored.device_key_fingerprint != pki::fingerprint(b"mqtt"),
            "已保存的设备身份使用 MQTT，请为原生客户端指定独立身份目录"
        );
        if stored.device_key_fingerprint == fingerprint
            && stored.identity.expires_at > pki::now()
            && stored.tunnel_ca.is_none()
            && stored.identity_ca.is_none()
            && let Ok((tls, trust)) = self.connector(&stored)
        {
            store.upgrade(record.replacement)?;
            return Ok(ActiveIdentity {
                identity: stored.identity,
                tls,
                trust,
            });
        }
        self.enroll_with_root(store, root, fingerprint, Some(&stored.identity.key))
            .await
    }

    /// 候选写入与身份切换全程持有卷锁。只有签发响应通过根证书、私钥和口令校验才提交。
    pub(super) async fn enroll_with_root(
        &self,
        store: &IdentityStore<'_>,
        root: &str,
        fingerprint: &str,
        previous_key: Option<&str>,
    ) -> Result<ActiveIdentity> {
        pki::pqc_roots(root).context("验证重新领证的 PQC 根 CA")?;
        let mut pending = store.root_pending(fingerprint, previous_key)?;
        let archive = store.enrollment_archive(fingerprint)?;
        let isolated = if pending.is_none() && (store.needs_isolation()? || archive.try_exists()?) {
            let slot = IdentityStore::lock(&archive)?;
            ensure!(slot.load_current()?.is_none(), "新申请目录已有设备身份");
            pending = slot.root_pending(fingerprint, previous_key)?;
            Some(slot)
        } else {
            None
        };
        let candidates = isolated.as_ref().unwrap_or(store);
        let pending = match pending {
            Some(pending) => pending,
            None => candidates.new_pending_enrollment(fingerprint)?,
        };
        let stored = self
            .issue_root_identity(candidates, root, fingerprint, pending)
            .await?;
        let (tls, trust) = self.connector(&stored)?;
        store.replace_current(&stored)?;
        store.clear_pending();
        if let Some(slot) = isolated {
            slot.clear_pending();
        }
        Ok(ActiveIdentity {
            identity: stored.identity,
            tls,
            trust,
        })
    }

    async fn issue_root_identity(
        &self,
        candidates: &IdentityStore<'_>,
        root: &str,
        fingerprint: &str,
        mut pending: Pending,
    ) -> Result<StoredIdentity> {
        // 独立网关 CA 只用于建立 HTTP/3，返回的设备证书仍须由部署根验证。
        let gateway_root = self.web_ca.as_deref().unwrap_or(root);
        let mut replaced = false;
        loop {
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
            match response {
                Response::Issued {
                    chain,
                    expires_at,
                    transport_token,
                    ..
                } => {
                    return Ok(StoredIdentity {
                        identity: Identity {
                            chain,
                            key: pending.key,
                            expires_at,
                        },
                        device_key_fingerprint: fingerprint.to_owned(),
                        transport_token,
                        tunnel_ca: None,
                        identity_ca: None,
                    });
                }
                Response::InitialCandidateExpired if !replaced => {
                    // 仅按已认证服务端确认的退役状态换钥，丢包和超时复用同一申请。
                    pending = candidates.new_pending_enrollment(fingerprint)?;
                    replaced = true;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                _ => anyhow::bail!(
                    "服务端拒绝设备证书申请，请核对网关地址、原生客户端密钥和启用状态"
                ),
            }
        }
    }
}
