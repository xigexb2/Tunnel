//! 加载中微子 TLS 服务端身份并限制握手时间。
//!
//! 创建时间：2026-12-11T21:01:31+08:00
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::{Context, Result, ensure};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    version::{TLS12, TLS13},
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{fs, io::AsyncReadExt, net::TcpStream, time::timeout};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use zeroize::{Zeroize, Zeroizing};

/// 证书链和私钥文件各自允许的最大字节数。
const MAX_PEM_FILE: u64 = 64 * 1024;

/// 等待 TLS 握手完成的最长时间，与上游 Netty SslHandler 的默认期限一致。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 从独立的证书链和单个私钥构建中微子 TLS 1.3 接入。
pub(super) async fn load(certificate: &Path, private_key: &Path) -> Result<TlsAcceptor> {
    let cert_pem = read_pem(certificate)
        .await
        .context("读取中微子 TLS 证书链")?;
    let chain = tunnel_pki::certificates(&cert_pem).context("解析中微子 TLS 证书链")?;
    let key_pem = read_pem(private_key).await.context("读取中微子 TLS 私钥")?;
    let mut input = key_pem.as_bytes();
    let mut key = rustls_pemfile::private_key(&mut input)
        .context("解析中微子 TLS 私钥")?
        .context("中微子 TLS 私钥文件中没有可用私钥")?;
    match rustls_pemfile::private_key(&mut input) {
        Ok(None) => {}
        Ok(Some(mut extra)) => {
            key.zeroize();
            extra.zeroize();
            anyhow::bail!("中微子 TLS 私钥文件只能包含一个私钥");
        }
        Err(error) => {
            key.zeroize();
            return Err(error).context("解析中微子 TLS 私钥");
        }
    }

    // 官方客户端通过 JKS 信任服务端，客户端身份由后续中微子认证确定。
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        // JDK 21 的 SSLContext("TLS") 默认同时启用 TLS 1.2 和 1.3。
        .with_protocol_versions(&[&TLS13, &TLS12])?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("中微子 TLS 证书链与私钥不可用")?;
    config.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// 在限时内握手，失败或取消会关闭传入的 TCP 连接。
pub(super) async fn handshake(
    acceptor: TlsAcceptor,
    stream: TcpStream,
) -> Result<TlsStream<TcpStream>> {
    timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .context("中微子 TLS 握手超时")?
        .context("中微子 TLS 握手失败")
}

/// 读取有界 PEM 数据，缓冲区在释放时清零。
async fn read_pem(path: &Path) -> Result<Zeroizing<String>> {
    ensure!(
        fs::metadata(path).await?.is_file(),
        "PEM 路径须指向普通文件"
    );
    let file = fs::File::open(path).await?;
    ensure!(file.metadata().await?.is_file(), "PEM 路径须指向普通文件");
    let mut pem = Zeroizing::new(String::new());
    file.take(MAX_PEM_FILE + 1).read_to_string(&mut pem).await?;
    ensure!(pem.len() as u64 <= MAX_PEM_FILE, "PEM 文件超过大小上限");
    Ok(pem)
}
