//! 公网证书支持业务 PEM 合包和外部签发器发布的证书链、私钥文件。

use anyhow::{Context, Result, bail, ensure};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::Item;
use std::{
    io::BufReader,
    path::{Path, PathBuf},
};
use tokio::{fs::File, io::AsyncReadExt};

const MAX_IDENTITY: u64 = 512 * 1024;

#[derive(Clone, Eq, PartialEq)]
pub enum PublicIdentitySource {
    Bundle(PathBuf),
    External { chain: PathBuf, key: PathBuf },
}

pub(super) enum Candidate {
    Bundle(Vec<u8>),
    External { chain: Vec<u8>, key: Vec<u8> },
}

pub(super) fn parse_uploaded(
    certificates: &[u8],
    private_key: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut chain = Vec::new();
    strict_pem(certificates, &["CERTIFICATE"])?;
    strict_pem(
        private_key,
        &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
    )?;
    read_pem(certificates, Some(&mut chain), None)?;
    let mut parsed_key = None;
    read_pem(private_key, None, Some(&mut parsed_key))?;
    Ok((chain, parsed_key.context("HTTPS 证书材料缺少私钥")?))
}

fn strict_pem(bytes: &[u8], types: &[&str]) -> Result<()> {
    let text = std::str::from_utf8(bytes).context("PEM 文件必须为 UTF-8")?;
    let mut current = None;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match current {
            Some(label)
                if line
                    .strip_prefix("-----END ")
                    .and_then(|value| value.strip_suffix("-----"))
                    == Some(label) =>
            {
                current = None;
            }
            Some(_) => ensure!(
                line.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')),
                "PEM 数据包含无效内容"
            ),
            None => {
                let label = line
                    .strip_prefix("-----BEGIN ")
                    .and_then(|value| value.strip_suffix("-----"))
                    .filter(|label| types.contains(label))
                    .context("PEM 块类型无效")?;
                current = Some(label);
            }
        }
    }
    ensure!(current.is_none(), "PEM 块未结束");
    Ok(())
}

impl PublicIdentitySource {
    pub(super) async fn read(&self) -> Result<Candidate> {
        match self {
            Self::Bundle(path) => Ok(Candidate::Bundle(read(path).await?)),
            Self::External { chain, key } => {
                let (chain, key) = tokio::try_join!(read(chain), read(key))?;
                ensure!(
                    chain.len() + key.len() <= MAX_IDENTITY as usize,
                    "HTTPS 证书与私钥合计过大"
                );
                Ok(Candidate::External { chain, key })
            }
        }
    }
}

impl Candidate {
    pub(super) fn digest(&self) -> String {
        match self {
            Self::Bundle(bytes) => tunnel_pki::fingerprint(bytes),
            Self::External { chain, key } => {
                format!(
                    "{}:{}",
                    tunnel_pki::fingerprint(chain),
                    tunnel_pki::fingerprint(key)
                )
            }
        }
    }

    pub(super) fn parse(&self) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let mut chain = Vec::new();
        let mut key = None;
        match self {
            Self::Bundle(bytes) => {
                read_pem(bytes, Some(&mut chain), Some(&mut key))?;
            }
            Self::External {
                chain: certificates,
                key: private_key,
            } => {
                read_pem(certificates, Some(&mut chain), None)?;
                read_pem(private_key, None, Some(&mut key))?;
            }
        }
        Ok((chain, key.context("HTTPS 证书材料缺少私钥")?))
    }
}

fn read_pem(
    bytes: &[u8],
    mut chain: Option<&mut Vec<CertificateDer<'static>>>,
    mut key: Option<&mut Option<PrivateKeyDer<'static>>>,
) -> Result<()> {
    let mut reader = BufReader::new(bytes);
    while let Some(item) = rustls_pemfile::read_one(&mut reader)? {
        let candidate = match item {
            Item::X509Certificate(certificate) => {
                let chain = chain.as_mut().context("HTTPS 私钥文件不能包含证书")?;
                chain.push(certificate);
                ensure!(chain.len() <= 8, "HTTPS 证书链过长");
                continue;
            }
            Item::Pkcs1Key(key) => PrivateKeyDer::Pkcs1(key),
            Item::Pkcs8Key(key) => PrivateKeyDer::Pkcs8(key),
            Item::Sec1Key(key) => PrivateKeyDer::Sec1(key),
            _ => bail!("HTTPS 证书材料携带无关对象"),
        };
        let key = key.as_mut().context("HTTPS 证书链文件不能包含私钥")?;
        ensure!(
            key.replace(candidate).is_none(),
            "HTTPS 证书材料包含多个私钥"
        );
    }
    Ok(())
}

async fn read(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path).await?;
    let metadata = file.metadata().await?;
    ensure!(metadata.is_file(), "HTTPS 证书材料路径必须指向普通文件");
    ensure!(metadata.len() <= MAX_IDENTITY, "HTTPS 证书材料文件过大");
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_IDENTITY + 1).read_to_end(&mut bytes).await?;
    ensure!(bytes.len() as u64 <= MAX_IDENTITY, "HTTPS 证书材料文件过大");
    Ok(bytes)
}
