//! 解析并校验域名上传的证书链与私钥 PEM 内容

use anyhow::{Context, Result, bail, ensure};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::Item;
use std::io::BufReader;

pub(super) fn parse_uploaded(
    certificates: &[u8],
    private_key: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    ensure!(certificates.len() <= 48 * 1024, "证书链最大 48 KiB");
    let mut chain = Vec::new();
    let blocks = strict_pem(certificates, &["CERTIFICATE"])?;
    read_pem(certificates, Some(&mut chain), None)?;
    ensure!(!chain.is_empty(), "HTTPS 证书链为空");
    ensure!(chain.len() == blocks, "HTTPS 证书链包含未解析的 PEM 块");
    Ok((chain, parse_key(private_key)?))
}

pub(super) fn parse_key(private_key: &[u8]) -> Result<PrivateKeyDer<'static>> {
    ensure!(private_key.len() <= 16 * 1024, "业务私钥最大 16 KiB");
    let blocks = strict_pem(
        private_key,
        &["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"],
    )
    .context("HTTPS 私钥须为未加密的 PKCS#8、SEC1 或 PKCS#1 PEM")?;
    ensure!(blocks == 1, "业务私钥文件须包含且仅包含一个私钥块");
    let mut parsed_key = None;
    read_pem(private_key, None, Some(&mut parsed_key))?;
    parsed_key.context("HTTPS 证书材料缺少私钥")
}

fn strict_pem(bytes: &[u8], types: &[&str]) -> Result<usize> {
    let text = std::str::from_utf8(bytes).context("PEM 文件必须为 UTF-8")?;
    let mut current = None;
    let mut blocks = 0;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match current {
            Some(label)
                if line
                    .strip_prefix("-----END ")
                    .and_then(|value| value.strip_suffix("-----"))
                    == Some(label) =>
            {
                current = None;
                blocks += 1;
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
    Ok(blocks)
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
            Item::Pkcs8Key(key) => PrivateKeyDer::Pkcs8(key),
            Item::Pkcs1Key(key) => PrivateKeyDer::Pkcs1(key),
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
