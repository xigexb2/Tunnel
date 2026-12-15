//! 在提供端建立的工作流上验证 Web 源站，业务流量与健康检查共用信任策略。
//!
//! 创建时间：2026-12-15T16:45:08+08:00
//! 版本：0.0.3
//! 作者：xigexb

use super::work::PublicStream;
use anyhow::{Context, Result};
use rustls::{ClientConfig, RootCertStore, client::Resumption, pki_types::ServerName};
use std::sync::Arc;
use tokio::{sync::OnceCell, task::spawn_blocking};
use tokio_rustls::TlsConnector;
use tunnel_storage::{PublicRouteConfig, WebOrigin};
use tunnel_transport::Io;

struct Connectors {
    web: TlsConnector,
    tls: TlsConnector,
}

static CONNECTORS: OnceCell<Connectors> = OnceCell::const_new();

/// 复用上层从拨号开始计算的连接时限，握手不另行延长期限。
pub(super) async fn connect(work: PublicStream, config: &PublicRouteConfig) -> Result<Box<dyn Io>> {
    let host = tls_host(work.origin(), config);
    wrap(work, host).await
}

/// 启用 TLS 的成员共享路由指定的校验名，未配置时使用本次选中成员的主机名。
pub(super) fn tls_host(origin: &WebOrigin, config: &PublicRouteConfig) -> Option<String> {
    origin.tls.then(|| {
        config
            .web_proxy
            .as_ref()
            .and_then(|options| options.ssl_name.as_ref())
            .unwrap_or(&origin.host)
            .clone()
    })
}

/// 明文目标直接转发。加密目标按域名发送 SNI，按 IP 访问时校验证书的 IP 地址。
pub(super) async fn wrap(
    stream: impl Io + 'static,
    tls_host: Option<String>,
) -> Result<Box<dyn Io>> {
    let Some(host) = tls_host else {
        return Ok(Box::new(stream));
    };
    let name = ServerName::try_from(host).context("Web 源站的 TLS 主机名无效")?;
    let stream = connectors()
        .await?
        .web
        .connect(name, stream)
        .await
        .context("Web 源站 TLS 握手失败")?;
    Ok(Box::new(stream))
}

/// 纯 TLS 探测不发送 HTTP 的 ALPN，适用于独立于 HTTP 的加密协议。
pub(super) async fn verify(stream: impl Io, host: String) -> Result<()> {
    let name = ServerName::try_from(host).context("TLS 探测主机名无效")?;
    connectors().await?.tls.connect(name, stream).await?;
    Ok(())
}

async fn connectors() -> Result<&'static Connectors> {
    CONNECTORS
        .get_or_try_init(|| async {
            // 系统证书库可能需要访问磁盘，避免阻塞异步工作线程。
            spawn_blocking(build_connector)
                .await
                .context("加载 Web 源站信任库失败")?
        })
        .await
}

fn build_connector() -> Result<Connectors> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    let (_, skipped) = roots.add_parsable_certificates(native.certs);
    if !native.errors.is_empty() || skipped != 0 {
        tracing::warn!(
            errors = native.errors.len(),
            skipped,
            "Web 源站部分系统根证书未加载"
        );
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // 不同提供端可使用相同的内网域名或 IP，不能跨提供端复用会话票据。
    config.resumption = Resumption::disabled();
    let tls = TlsConnector::from(Arc::new(config.clone()));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Connectors {
        tls,
        web: TlsConnector::from(Arc::new(config)),
    })
}
