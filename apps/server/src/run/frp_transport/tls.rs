//! 组装 FRP TCP 和 QUIC 共享的服务端 TLS 凭据及客户端证书验证策略
//!
//! 创建时间：2026-12-11T21:00:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::{Context, Result, bail};
use rustls::{
    RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ParsedCertificate, WebPkiClientVerifier},
    sign::{CertifiedKey, SingleCertAndKey},
};
use std::sync::Arc;

/// 校验管理面保存的 PEM 证书、私钥和信任根，未配置身份时创建临时证书。
pub(in crate::run) fn build_tls_config(
    cert: Option<&str>,
    key: Option<&str>,
    trusted_ca: Option<&str>,
) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match trusted_ca {
        Some(pem) => {
            let mut roots = RootCertStore::empty();
            for cert in tunnel_pki::certificates(pem).context("读取 FRP TLS 客户端信任根")?
            {
                roots.add(cert).context("解析 FRP TLS 客户端信任根")?;
            }
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .context("配置 FRP TLS 客户端证书验证")?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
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
    Ok(Arc::new(builder.with_cert_resolver(Arc::new(
        SingleCertAndKey::from(certified_key),
    ))))
}

/// 按 PEM 次序解析服务端证书，检查叶证书和全部中间证书的 DER。
fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let chain = tunnel_pki::certificates(pem).context("读取 FRP TLS 证书链")?;
    for cert in &chain {
        ParsedCertificate::try_from(cert).context("解析 FRP TLS 证书链")?;
    }
    Ok(chain)
}
