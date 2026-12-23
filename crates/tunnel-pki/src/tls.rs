//! Tunnel 的 TLS 1.3 和 QUIC 入口共用严格密码后端。

use crate::{Identity, key, pqc_certificates, pqc_roots};
use anyhow::Result;
use rustls::{
    ClientConfig, Error, ServerConfig, SignatureScheme,
    crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms, aws_lc_rs},
    pki_types::PrivateKeyDer,
    server::WebPkiClientVerifier,
    sign::SigningKey,
};
use std::sync::{Arc, LazyLock};

/// 为可能乱序抵达的 ML-DSA-87 证书链和握手签名预留有界重组窗口。
pub const QUIC_CRYPTO_BUFFER_BYTES: usize = 64 * 1024;

static PQC_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
    // QUIC Initial 按 RFC 9001 固定使用 AES-128，握手仍优先协商 AES-256。
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    let mapping = provider.signature_verification_algorithms.mapping;
    let index = mapping
        .iter()
        .position(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_87)
        .expect("AWS-LC 后端必须提供 ML-DSA-87");
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: mapping[index].1,
        mapping: &mapping[index..=index],
    };
    provider.key_provider = &PqcKeyProvider;
    Arc::new(provider)
});

#[derive(Debug)]
struct PqcKeyProvider;

impl KeyProvider for PqcKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> std::result::Result<Arc<dyn SigningKey>, Error> {
        let key = aws_lc_rs::sign::any_supported_type(&key_der)?;
        if key.choose_scheme(&[SignatureScheme::ML_DSA_87]).is_none() {
            return Err(Error::General("TLS 身份私钥须为 ML-DSA-87".into()));
        }
        Ok(key)
    }
}

/// 优先协商 ML-KEM-1024 密钥交换、ML-DSA-87 身份认证和 AES-256-GCM。
pub fn pqc_provider() -> Arc<CryptoProvider> {
    PQC_PROVIDER.clone()
}

/// 提供 RFC 9001 固定的 QUIC Initial 包保护套件。
pub fn quic_initial_suite() -> rustls::quic::Suite {
    aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(rustls::Tls13CipherSuite::quic_suite)
        .expect("AWS-LC 后端必须提供 QUIC Initial 包保护套件")
}

/// 构造仅允许 TLS 1.3 的服务端配置，要求客户端提供由信任锚验证的证书
pub fn server_tls(root: &str, identity: &Identity) -> Result<ServerConfig> {
    let provider = pqc_provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(pqc_roots(root)?), provider.clone())
            .build()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(pqc_certificates(&identity.chain)?, key(&identity.key)?)?;
    // 关闭会话票据，确保后续连接重新执行证书认证
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// 从已配置信任锚构造客户端配置，首次 HTTP/3 领证时可省略客户端证书
pub fn client_tls(root: &str, identity: Option<&Identity>) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(pqc_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(pqc_roots(root)?);
    let mut config = match identity {
        Some(id) => builder.with_client_auth_cert(pqc_certificates(&id.chain)?, key(&id.key)?)?,
        None => builder.with_no_client_auth(),
    };
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}
