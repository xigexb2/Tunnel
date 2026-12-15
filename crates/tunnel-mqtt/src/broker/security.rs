//! 仅控制外部 Broker 的传输和信任锚，不参与隧道内层身份协商。
//!
//! 创建时间：2026-12-15T20:21:09+08:00
//! 版本：0.0.3
//! 作者：xigexb

use super::{BrokerConfig, MAX_PEM, client_tls, read_material};
use anyhow::{Context, Result, bail, ensure};
use rumqttc::Transport;
use rustls::{
    ClientConfig, ConfigBuilder, RootCertStore, SignatureScheme,
    client::WantsClientCert,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::CertificateDer,
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock};
use x509_parser::{
    oid_registry::{OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS1_RSAENCRYPTION, OID_SIG_ED25519},
    prelude::parse_x509_certificate,
};

/// MQTT Broker 链路模式。未配置时保持原先的 PQC 要求，不自动降级。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BrokerSecurity {
    /// 明文传输 MQTT 报文，包括 Broker 认证凭据和主题。
    Plain,
    /// 常规 TLS 1.2 或 1.3，校验显式配置的 CA 或内置公共根。
    Tls,
    /// TLS 1.3、ML-KEM-1024、ML-DSA-87 和 AES-256-GCM。
    #[default]
    Pqc,
}

impl BrokerSecurity {
    /// 配置和运行时采用相同的 CA 解析与算法校验规则。
    pub fn validate_ca(self, pem: &str) -> Result<()> {
        self.roots(Some(pem)).map(|_| ())
    }

    fn roots(self, pem: Option<&str>) -> Result<RootCertStore> {
        match (self, pem) {
            (Self::Plain, _) => bail!("明文 MQTT Broker 不能配置 CA"),
            (Self::Pqc, None) => bail!("MQTT Broker 须配置一份 ML-DSA-87 CA 材料"),
            (Self::Pqc, Some(pem)) => tunnel_pki::pqc_roots(pem).context("校验 MQTT Broker CA"),
            (Self::Tls, None) => Ok(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            )),
            (Self::Tls, Some(pem)) => {
                // 显式信任锚独占信任范围，不能通过公共根绕过私有 CA 限制。
                let chain = tunnel_pki::certificates(pem)?;
                self.validate_chain(&chain)?;
                let mut roots = RootCertStore::empty();
                for cert in chain {
                    roots.add(cert).context("MQTT Broker CA 无效")?;
                }
                Ok(roots)
            }
        }
    }

    pub(super) fn validate_chain(self, chain: &[CertificateDer<'_>]) -> Result<()> {
        match self {
            Self::Plain => bail!("明文 MQTT Broker 不能配置 TLS 证书"),
            Self::Pqc => return tunnel_pki::validate_pqc_chain(chain),
            Self::Tls => {}
        }
        ensure!(!chain.is_empty(), "MQTT 证书链不能为空");
        for der in chain {
            let (rest, cert) = parse_x509_certificate(der.as_ref())
                .map_err(|_| anyhow::anyhow!("MQTT 证书 DER 无效"))?;
            let oid = &cert.public_key().algorithm.algorithm;
            ensure!(
                rest.is_empty()
                    && (oid == &OID_PKCS1_RSAENCRYPTION
                        || oid == &OID_KEY_TYPE_EC_PUBLIC_KEY
                        || oid == &OID_SIG_ED25519),
                "常规 MQTT TLS 需要 RSA、ECDSA 或 Ed25519 证书"
            );
        }
        Ok(())
    }

    pub(super) fn provider(self) -> Result<Arc<CryptoProvider>> {
        static STANDARD: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = vec![
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::SECP256R1,
                aws_lc_rs::kx_group::SECP384R1,
            ];
            // AWS-LC 将 ML-DSA 握手签名放在常规算法之后，常规模式不向对端宣告它们。
            let schemes = &mut provider.signature_verification_algorithms.mapping;
            if let Some(first) = schemes.iter().position(|(scheme, _)| {
                matches!(
                    scheme,
                    SignatureScheme::ML_DSA_44
                        | SignatureScheme::ML_DSA_65
                        | SignatureScheme::ML_DSA_87
                )
            }) {
                *schemes = &schemes[..first];
            }
            Arc::new(provider)
        });
        match self {
            Self::Plain => bail!("明文 MQTT Broker 没有 TLS 配置"),
            Self::Pqc => Ok(tunnel_pki::pqc_provider()),
            Self::Tls => Ok(STANDARD.clone()),
        }
    }

    fn tls_builder(self, ca: Option<&str>) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>> {
        let builder = ClientConfig::builder_with_provider(self.provider()?);
        let builder = match self {
            Self::Tls => builder
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?,
            Self::Pqc => builder.with_protocol_versions(&[&rustls::version::TLS13])?,
            Self::Plain => bail!("明文 MQTT Broker 没有 TLS 配置"),
        };
        Ok(builder.with_root_certificates(self.roots(ca)?))
    }
}

impl BrokerConfig {
    pub(super) async fn transport(&self) -> Result<Transport> {
        if self.security == BrokerSecurity::Plain {
            return Ok(Transport::tcp());
        }
        let ca_file = match &self.ca_pem {
            Some(path) => Some(
                read_material(path, MAX_PEM)
                    .await
                    .context("读取 MQTT Broker CA")?,
            ),
            None => None,
        };
        let ca_bytes = self
            .ca_inline
            .as_deref()
            .or_else(|| ca_file.as_ref().map(|bytes| bytes.as_slice()));
        let ca = ca_bytes
            .map(std::str::from_utf8)
            .transpose()
            .context("MQTT Broker CA 须为 UTF-8 PEM")?;
        let builder = self.security.tls_builder(ca)?;
        let mut tls = match (
            &self.client_cert_pem,
            &self.client_key_pem,
            &self.client_tls_inline,
        ) {
            (Some(cert), Some(key), None) => {
                let cert = read_material(cert, MAX_PEM)
                    .await
                    .context("读取 MQTT 客户端证书")?;
                let key = read_material(key, MAX_PEM)
                    .await
                    .context("读取 MQTT 客户端私钥")?;
                let (chain, key) = client_tls::parse(self.security, &cert, &key)?;
                builder.with_client_auth_cert(chain, key)?
            }
            (None, None, Some(identity)) => {
                let (chain, key) = client_tls::parse(
                    self.security,
                    identity.certificate(),
                    identity.private_key(),
                )?;
                builder.with_client_auth_cert(chain, key)?
            }
            _ => builder.with_no_client_auth(),
        };
        tls.resumption = rustls::client::Resumption::disabled();
        Ok(Transport::tls_with_config(tls.into()))
    }
}
