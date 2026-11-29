//! 以独立信任根校验固定 HTTPS 上游证书及主机名

use super::ReverseHttpTls;
use anyhow::{Context, Result, ensure};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{fs::File, io::Read, sync::Arc};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};

const MAX_CA_BYTES: u64 = 256 * 1024;

pub(super) struct UpstreamTls {
    connector: TlsConnector,
    name: ServerName<'static>,
}

impl UpstreamTls {
    pub(super) fn prepare(tls: ReverseHttpTls<'_>) -> Result<Self> {
        let name =
            ServerName::try_from(tls.server_name.to_owned()).context("HTTPS 上游的证书名称无效")?;
        ensure!(
            tls.ca_file.metadata()?.is_file(),
            "HTTPS 上游 CA 必须为 PEM 文件"
        );
        let file = File::open(tls.ca_file).context("打开 HTTPS 上游 CA 文件")?;
        ensure!(file.metadata()?.is_file(), "HTTPS 上游 CA 必须为 PEM 文件");
        let mut pem = String::new();
        file.take(MAX_CA_BYTES + 1)
            .read_to_string(&mut pem)
            .context("读取 HTTPS 上游 CA 文件")?;
        ensure!(
            pem.len() as u64 <= MAX_CA_BYTES,
            "HTTPS 上游 CA 文件超过 256 KiB"
        );
        let mut roots = RootCertStore::empty();
        for certificate in tunnel_pki::certificates(&pem).context("解析 HTTPS 上游 CA 文件")?
        {
            roots.add(certificate).context("加载 HTTPS 上游信任根")?;
        }
        let mut config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            name,
        })
    }

    pub(super) async fn connect(&self, tcp: TcpStream) -> Result<TlsStream<TcpStream>> {
        self.connector
            .connect(self.name.clone(), tcp)
            .await
            .context("校验 HTTPS 上游证书")
    }
}
