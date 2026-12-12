//! 组装 FRP TCP 和 QUIC 共享的服务端 TLS 凭据及客户端证书验证策略
//!
//! 创建时间：2026-12-11T21:00:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::PeerCertificate;
use anyhow::{Context, Result, bail};
use rustls::{
    RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
    server::{ParsedCertificate, WebPkiClientVerifier, danger::ClientCertVerifier},
    sign::{CertifiedKey, SingleCertAndKey},
};
use std::sync::Arc;

/// 共享监听端验证两类信任根，入口凭据仍遵守管理员配置的客户端 CA 约束。
#[derive(Clone)]
pub(in crate::run) struct TlsPolicy {
    pub(in crate::run) config: Arc<ServerConfig>,
    managed_config: Arc<ServerConfig>,
    legacy: Option<Arc<dyn ClientCertVerifier>>,
    allow_legacy: bool,
}

impl TlsPolicy {
    /// 共享入口只接受逐实例登录，保留相同的服务端证书和 TLS 信任根。
    pub(in crate::run) fn managed_only(&self) -> Self {
        Self {
            config: self.managed_config.clone(),
            allow_legacy: false,
            ..self.clone()
        }
    }

    /// 从已完成握手的连接取叶证书指纹，并独立判断其是否满足入口凭据的信任策略。
    pub(in crate::run) fn peer(&self, chain: &[CertificateDer<'_>]) -> PeerCertificate {
        let Some((leaf, intermediates)) = chain.split_first() else {
            return PeerCertificate {
                fingerprint: None,
                cert_trusted_for_legacy: self.allow_legacy && self.legacy.is_none(),
            };
        };
        let cert_trusted_for_legacy = self.allow_legacy
            && self.legacy.as_ref().is_none_or(|verifier| {
                verifier
                    .verify_client_cert(leaf, intermediates, UnixTime::now())
                    .is_ok()
            });
        PeerCertificate {
            fingerprint: Some(tunnel_pki::frp_client::fingerprint(leaf.as_ref())),
            cert_trusted_for_legacy,
        }
    }
}

/// 校验管理面保存的 PEM 证书、私钥和信任根，未配置身份时创建临时证书。
pub(in crate::run) fn build_tls_config(
    cert: Option<&str>,
    key: Option<&str>,
    trusted_ca: Option<&str>,
    managed_ca: Option<&str>,
) -> Result<TlsPolicy> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let mut roots = RootCertStore::empty();
    let legacy = if let Some(pem) = trusted_ca {
        add_roots(&mut roots, pem)?;
        Some(
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
                .build()
                .context("配置 FRP 入口凭据的客户端证书验证")?,
        )
    } else {
        None
    };
    if let Some(pem) = managed_ca {
        add_roots(&mut roots, pem)?;
    }
    let (builder, strict_builder) = if roots.is_empty() {
        (builder.with_no_client_auth(), None)
    } else {
        let roots = Arc::new(roots);
        let strict = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .context("配置 FRP TLS 客户端证书验证")?;
        if legacy.is_none() {
            // 共享入口要求证书。专用入口同时接受原有的不带证书的 Token/OIDC 登录。
            let dedicated = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
                .allow_unauthenticated()
                .build()
                .context("配置 FRP 专用入口可选客户端证书")?;
            let strict_builder = builder.clone().with_client_cert_verifier(strict);
            (
                builder.with_client_cert_verifier(dedicated),
                Some(strict_builder),
            )
        } else {
            (builder.with_client_cert_verifier(strict), None)
        }
    };
    let (chain, key) = match (cert, key) {
        (Some(cert), Some(key)) => (
            certificates(cert)?,
            rustls_pemfile::private_key(&mut key.as_bytes())
                .context("读取 FRP TLS 私钥")?
                .context("FRP TLS 私钥 PEM 没有有效的私钥")?,
        ),
        (None, None) => {
            // FRP 客户端未配置信任源时可连接由服务端临时生成身份的监听
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
                    .context("生成 FRP 临时 TLS 证书")?;
            (
                vec![cert.into()],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(signing_key.serialize_der())),
            )
        }
        _ => bail!("FRP TLS 证书及私钥必须同时配置"),
    };
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .context("解析 FRP TLS 私钥")?;
    let certified_key = CertifiedKey::new(chain, signing_key);
    certified_key
        .keys_match()
        .context("验证 FRP TLS 证书和私钥")?;
    let certificate = Arc::new(SingleCertAndKey::from(certified_key));
    let config = Arc::new(builder.with_cert_resolver(certificate.clone()));
    let managed_config = strict_builder.map_or_else(
        || config.clone(),
        |builder| Arc::new(builder.with_cert_resolver(certificate)),
    );
    Ok(TlsPolicy {
        config,
        managed_config,
        legacy,
        allow_legacy: true,
    })
}

/// 加载一组客户端签发 CA，任一证书解析失败即拒绝该配置。
fn add_roots(roots: &mut RootCertStore, pem: &str) -> Result<()> {
    for cert in tunnel_pki::certificates(pem).context("读取 FRP TLS 客户端信任根")? {
        roots.add(cert).context("解析 FRP TLS 客户端信任根")?;
    }
    Ok(())
}

/// 按 PEM 次序解析服务端证书，检查叶证书和全部中间证书的 DER。
fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let chain = tunnel_pki::certificates(pem).context("读取 FRP TLS 证书链")?;
    for cert in &chain {
        ParsedCertificate::try_from(cert).context("解析 FRP TLS 证书链")?;
    }
    Ok(chain)
}
