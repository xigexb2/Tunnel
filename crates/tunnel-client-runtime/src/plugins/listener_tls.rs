//! 加载本地插件的证书与私钥，构建 TLS 1.3 入口

use anyhow::{Context, Result, ensure};
use rustls::{ServerConfig, version::TLS13};
use rustls_pemfile::Item;
use std::{fs::File, io::Read, path::Path, sync::Arc};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

const MAX_CERT_BYTES: u64 = 256 * 1024;
const MAX_KEY_BYTES: u64 = 64 * 1024;
const MAX_CHAIN: usize = 8;

pub(super) fn prepare(
    certificate_file: &Path,
    key_file: &Path,
    alpn_protocols: &[&[u8]],
) -> Result<TlsAcceptor> {
    let cert = read(certificate_file, MAX_CERT_BYTES).context("读取 TLS 插件证书链")?;
    let mut chain = Vec::new();
    for item in rustls_pemfile::read_all(&mut cert.as_slice()) {
        let Item::X509Certificate(certificate) = item.context("解析 TLS 插件证书链")? else {
            anyhow::bail!("TLS 插件证书文件仅允许包含证书");
        };
        ensure!(
            chain.len() < MAX_CHAIN,
            "TLS 插件证书链最多包含 {MAX_CHAIN} 张证书"
        );
        chain.push(certificate);
    }
    ensure!(!chain.is_empty(), "TLS 插件证书文件缺少证书");
    let pem = read(key_file, MAX_KEY_BYTES).context("读取 TLS 插件私钥")?;
    let mut reader = pem.as_slice();
    let private_key = match rustls_pemfile::read_one(&mut reader).context("解析 TLS 插件私钥")?
    {
        Some(Item::Pkcs1Key(key)) => key.into(),
        Some(Item::Pkcs8Key(key)) => key.into(),
        Some(Item::Sec1Key(key)) => key.into(),
        _ => anyhow::bail!("TLS 插件私钥文件必须包含一个 PEM 私钥"),
    };
    ensure!(
        rustls_pemfile::read_one(&mut reader)
            .context("解析 TLS 插件私钥")?
            .is_none(),
        "TLS 插件私钥文件只能包含一个私钥"
    );
    let mut tls = ServerConfig::builder_with_protocol_versions(&[&TLS13])
        .with_no_client_auth()
        .with_single_cert(chain, private_key)
        .context("TLS 插件证书和私钥不匹配或无效")?;
    tls.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    tls.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

fn read(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        path.metadata()?.is_file(),
        "TLS 插件 PEM 路径必须是普通文件"
    );
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "TLS 插件 PEM 路径必须是普通文件");
    ensure!(metadata.len() <= limit, "TLS 插件 PEM 文件过大");
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit as usize + 1));
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "TLS 插件 PEM 文件过大");
    Ok(bytes)
}
