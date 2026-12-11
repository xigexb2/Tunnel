//! 组装 FRP TCP 和 QUIC 共享的服务端 TLS 凭据及客户端证书验证策略
//!
//! 创建时间：2026-12-11T21:00:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::{Context, Result, bail, ensure};
use rustls::{
    RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::{fs::File, io::BufReader, path::Path, sync::Arc};

/// 加载 PEM 证书、私钥和可选的双向 TLS 信任根，未配置证书时创建临时身份
pub(in crate::run) fn build_tls_config(
    cert: Option<&Path>,
    key: Option<&Path>,
    trusted_ca: Option<&Path>,
) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match trusted_ca {
        Some(path) => {
            let mut roots = RootCertStore::empty();
            for cert in certificates(path)? {
                roots
                    .add(cert)
                    .with_context(|| format!("解析 FRP TLS 客户端信任根 {}", path.display()))?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .context("配置 FRP TLS 客户端证书验证")?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let (chain, key) = match (cert, key) {
        (Some(cert), Some(key)) => (certificates(cert)?, private_key(key)?),
        (None, None) => {
            // FRP 客户端未配置信任源时可连接由服务端临时生成身份的监听
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
                    .context("生成 FRP 临时 TLS 证书")?;
            (
                vec![cert.into()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
        }
        _ => bail!("FRP TLS 证书及私钥必须同时配置"),
    };
    let config = builder
        .with_single_cert(chain, key)
        .context("验证 FRP TLS 证书和私钥")?;
    Ok(Arc::new(config))
}

/// 读取 PEM 文件中的证书，按原顺序返回证书链
fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(
        File::open(path).with_context(|| format!("打开 FRP TLS 证书 {}", path.display()))?,
    );
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("读取 FRP TLS 证书 {}", path.display()))?;
    ensure!(!certs.is_empty(), "FRP TLS 文件没有证书 {}", path.display());
    Ok(certs)
}

/// 读取 rustls 支持的 PEM 私钥，返回第一把有效的私钥
fn private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(
        File::open(path).with_context(|| format!("打开 FRP TLS 私钥 {}", path.display()))?,
    );
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("读取 FRP TLS 私钥 {}", path.display()))?
        .with_context(|| format!("FRP TLS 文件没有私钥 {}", path.display()))
}
