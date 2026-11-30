//! 单文件导入业务叶证书、证书链和私钥，确认完整后热切换

use anyhow::{Context, Result, bail, ensure};
use rustls::{
    ServerConfig,
    client::verify_server_name,
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pemfile::Item;
use std::{
    io::BufReader,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{fs::File, io::AsyncReadExt, sync::watch, time::interval};
use tunnel_pki as pki;
use x509_parser::{extensions::ParsedExtension, prelude::parse_x509_certificate};

const MAX_IDENTITY: u64 = 512 * 1024;
const RELOAD_PERIOD: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(in crate::public_ingress) struct Generation {
    pub config: Arc<ServerConfig>,
    pub expires_at: i64,
}

#[derive(Debug)]
struct DomainCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for DomainCertificate {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = ServerName::try_from(hello.server_name()?).ok()?;
        let leaf = ParsedCertificate::try_from(self.0.end_entity_cert().ok()?).ok()?;
        verify_server_name(&leaf, &name).ok()?;
        Some(self.0.clone())
    }
}

pub(in crate::public_ingress) async fn load_initial(path: &Path) -> Result<Generation> {
    let bytes = read(path).await.context("读取初始 HTTPS 业务证书")?;
    parse(bytes).await.context("初始 HTTPS 业务证书不可用")
}

/// 无效候选不影响当前有效证书。每次切换均替换完整配置引用
pub(in crate::public_ingress) async fn reload(
    path: PathBuf,
    publish: watch::Sender<Generation>,
) -> Result<()> {
    let mut ticks = interval(RELOAD_PERIOD);
    let mut observed = None;
    let mut last_unavailable = false;
    loop {
        ticks.tick().await;
        let bytes = match read(&path).await {
            Ok(bytes) => {
                last_unavailable = false;
                bytes
            }
            Err(error) => {
                if !last_unavailable {
                    tracing::warn!(%error, "HTTPS 业务证书暂不可读");
                    last_unavailable = true;
                }
                continue;
            }
        };
        let digest = pki::fingerprint(&bytes);
        if observed.as_ref() == Some(&digest) {
            continue;
        }
        observed = Some(digest);
        match parse(bytes).await {
            Ok(next) => {
                tracing::info!(expires_at = next.expires_at, "HTTPS 业务证书已加载");
                publish.send(next).context("HTTPS 证书监听已经结束")?;
            }
            Err(error) => tracing::warn!(%error, "HTTPS 业务证书候选未通过检查"),
        }
    }
}

async fn read(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path).await?;
    let metadata = file.metadata().await?;
    ensure!(metadata.is_file(), "HTTPS 证书路径必须指向普通文件");
    let mut bytes = Vec::with_capacity(metadata.len().min(MAX_IDENTITY) as usize);
    file.take(MAX_IDENTITY + 1).read_to_end(&mut bytes).await?;
    ensure!(bytes.len() as u64 <= MAX_IDENTITY, "HTTPS 证书文件过大");
    Ok(bytes)
}

async fn parse(bytes: Vec<u8>) -> Result<Generation> {
    tokio::task::spawn_blocking(move || build(&bytes)).await?
}

fn build(bytes: &[u8]) -> Result<Generation> {
    let mut reader = BufReader::new(bytes);
    let mut chain = Vec::new();
    let mut key = None;
    while let Some(item) = rustls_pemfile::read_one(&mut reader)? {
        let candidate = match item {
            Item::X509Certificate(certificate) => {
                chain.push(certificate);
                ensure!(chain.len() <= 8, "HTTPS 证书链过长");
                continue;
            }
            Item::Pkcs1Key(key) => PrivateKeyDer::Pkcs1(key),
            Item::Pkcs8Key(key) => PrivateKeyDer::Pkcs8(key),
            Item::Sec1Key(key) => PrivateKeyDer::Sec1(key),
            _ => bail!("HTTPS 证书文件携带无关对象"),
        };
        ensure!(
            key.replace(candidate).is_none(),
            "HTTPS 证书文件包含多个私钥"
        );
    }
    let key = key.context("HTTPS 证书文件缺少私钥")?;
    let expires_at = validate_chain(&chain)?;
    let certificate = CertifiedKey::from_der(chain, key, &ring::default_provider())?;
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DomainCertificate(Arc::new(certificate))));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Generation {
        config: Arc::new(config),
        expires_at,
    })
}

fn validate_chain(chain: &[CertificateDer<'_>]) -> Result<i64> {
    ensure!(!chain.is_empty(), "HTTPS 证书文件缺少叶证书");
    let parsed = chain
        .iter()
        .map(|certificate| {
            let (remaining, parsed) = parse_x509_certificate(certificate.as_ref())
                .map_err(|_| anyhow::anyhow!("HTTPS 证书格式无效"))?;
            ensure!(remaining.is_empty(), "HTTPS 证书包含额外数据");
            Ok(parsed)
        })
        .collect::<Result<Vec<_>>>()?;
    let now = pki::now();
    let mut expires_at = i64::MAX;
    for (index, cert) in parsed.iter().enumerate() {
        let validity = cert.validity();
        let expiration = validity.not_after.timestamp();
        ensure!(
            validity.not_before.timestamp() <= now && now < expiration,
            "HTTPS 证书尚未生效或已经过期"
        );
        expires_at = expires_at.min(expiration);
        if index == 0 {
            ensure!(!cert.is_ca(), "业务 HTTPS 叶证书不能是 CA");
            ensure!(
                cert.subject_alternative_name()?.is_some_and(|names| {
                    names.value.general_names.iter().any(|name| {
                        matches!(name, x509_parser::extensions::GeneralName::DNSName(_))
                    })
                }),
                "HTTPS 证书必须包含业务域名"
            );
            for extension in cert.extensions() {
                match extension.parsed_extension() {
                    ParsedExtension::ExtendedKeyUsage(usage) => ensure!(
                        usage.server_auth || usage.any,
                        "HTTPS 证书不允许用于服务端认证"
                    ),
                    ParsedExtension::KeyUsage(usage) => {
                        ensure!(usage.digital_signature(), "HTTPS 证书不允许数字签名")
                    }
                    _ => {}
                }
            }
        } else {
            let child = &parsed[index - 1];
            ensure!(
                cert.is_ca() && child.issuer() == cert.subject(),
                "HTTPS 证书链顺序或签发者无效"
            );
            child.verify_signature(Some(cert.public_key()))?;
        }
    }
    Ok(expires_at)
}
