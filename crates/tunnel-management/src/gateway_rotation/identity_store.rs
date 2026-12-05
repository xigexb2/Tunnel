//! 网关叶证书和私钥按 TLS 服务名保存在数据库，提交后才发布到运行时

use super::Published;
use anyhow::{Context, Result, bail};
use std::sync::Arc;
use tunnel_gateway::Tls;
use tunnel_pki::{self as pki, Identity, Issuer};
use tunnel_storage::Database;
use zeroize::Zeroizing;

const NAMESPACE: &str = "gateway_leaf";

pub(super) struct Candidate {
    pub published: Published,
    pub tls: Tls,
}

pub(super) async fn load(
    db: &Database,
    host: &str,
    root: &str,
    issuer: &Arc<Issuer>,
) -> Result<Candidate> {
    let key = key(host);
    for _ in 0..4 {
        let previous = db.runtime_value(NAMESPACE, &key).await?.map(Zeroizing::new);
        if let Some(value) = &previous {
            let identity = decode(value)?;
            if signed_by(&identity, issuer)? {
                return Candidate::new(root, host, identity, true);
            }
        }
        let candidate = {
            let (host, root, issuer) = (host.to_owned(), root.to_owned(), Arc::clone(issuer));
            tokio::task::spawn_blocking(move || {
                Candidate::new(&root, &host, issuer.server(&host)?, false)
            })
            .await??
        };
        let value = encode(&candidate.published.identity)?;
        if db
            .compare_runtime_value(
                NAMESPACE,
                &key,
                previous.as_ref().map(|v| v.as_slice()),
                Some(&value),
            )
            .await?
        {
            return Ok(candidate);
        }
    }
    bail!("网关证书在启动期间持续发生变化")
}

pub(super) async fn refresh(
    db: &Database,
    host: &str,
    root: &str,
    issuer: &Issuer,
    active: &Identity,
) -> Result<Option<Candidate>> {
    let value = Zeroizing::new(
        db.runtime_value(NAMESPACE, &key(host))
            .await?
            .context("数据库缺少已发布的网关证书")?,
    );
    let known = encode(active)?;
    if *value == *known {
        return Ok(None);
    }
    let identity = decode(&value)?;
    // 托管 CA 切换由运行时换代完成，旧代次继续使用已验证的 TLS 快照。
    if !signed_by(&identity, issuer)? {
        return Ok(None);
    }
    Ok(Some(Candidate::new(root, host, identity, true)?))
}

pub(super) async fn compare_install(
    db: &Database,
    host: &str,
    previous: &Identity,
    next: &Identity,
) -> Result<bool> {
    let expected = encode(previous)?;
    let replacement = encode(next)?;
    db.compare_runtime_value(NAMESPACE, &key(host), Some(&expected), Some(&replacement))
        .await
}

impl Candidate {
    pub(super) fn new(
        root: &str,
        host: &str,
        identity: Identity,
        allow_expired: bool,
    ) -> Result<Self> {
        let certificate = if allow_expired && identity.expires_at <= pki::now() {
            pki::verify_server_at(root, host, &identity, identity.expires_at.saturating_sub(1))?
        } else {
            pki::verify_server(root, host, &identity)?
        };
        let tls = Tls::new(root, &identity)?;
        Ok(Self {
            published: Published {
                identity: Arc::new(identity),
                certificate,
            },
            tls,
        })
    }
}

fn key(host: &str) -> String {
    pki::fingerprint(host.as_bytes())
}

fn signed_by(identity: &Identity, issuer: &Issuer) -> Result<bool> {
    let chain = pki::certificates(&identity.chain)?;
    let certificate = chain.get(1).context("网关身份缺少签发证书")?;
    Ok(pki::fingerprint(certificate.as_ref()) == issuer.fingerprint())
}

fn encode(identity: &Identity) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(serde_json::to_vec(identity)?))
}

fn decode(value: &[u8]) -> Result<Identity> {
    serde_json::from_slice(value).context("读取数据库中的网关身份")
}
