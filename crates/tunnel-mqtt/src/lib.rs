//! 将外部 MQTT Broker 承载为带双向认证的隧道字节流。

mod broker;
mod raw;
mod rotation;
mod session;
mod topics;

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use rustls::{
    ClientConfig, ServerConfig, SignatureScheme,
    client::ResolvesClientCert,
    pki_types::{CertificateDer, ServerName},
    sign::CertifiedKey,
};
use tokio::{io::DuplexStream, time::timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

pub use broker::{BrokerConfig, BrokerSecurity, ClientTlsIdentity};
pub use topics::PeerTopics;
use topics::Role;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// 首次切换到会话主题后交给调用方的字节流与端到端 TLS 对端信息
pub struct Bridge {
    /// 应用持有的双工流，释放后由会话任务回收底层 MQTT 连接
    pub stream: DuplexStream,
    /// 握手校验通过的对端证书链，叶证书在首位
    pub peer_certificates: Vec<CertificateDer<'static>>,
    /// TLS 协商选中的应用协议，未协商时为空
    pub alpn_protocol: Option<Vec<u8>>,
}

/// Broker 确认连接之后的各 MQTT 隧道接入阶段。
#[derive(Clone, Copy)]
pub enum AcceptStage {
    BootstrapSubscription,
    WaitingForPeer,
    DeviceTls,
    DeviceAuthorization,
    SessionTopics,
}

/// 每次握手单独记录设备证书选择结果，防止服务端未请求客户端证书时退化为单向认证。
#[derive(Debug)]
struct DeviceIdentity {
    resolver: Arc<dyn ResolvesClientCert>,
    selected: AtomicBool,
}

impl ResolvesClientCert for DeviceIdentity {
    fn resolve(&self, roots: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        if !schemes.contains(&SignatureScheme::ML_DSA_87) {
            return None;
        }
        let key = self
            .resolver
            .resolve(roots, &[SignatureScheme::ML_DSA_87])?;
        tunnel_pki::validate_pqc_chain(&key.cert).ok()?;
        key.key.choose_scheme(&[SignatureScheme::ML_DSA_87])?;
        self.selected.store(true, Ordering::Release);
        Some(key)
    }

    fn has_certs(&self) -> bool {
        self.resolver.has_certs()
    }
}

/// 建立设备侧会话，握手和首次主题切换成功后交付应用流
pub async fn connect(
    config: &BrokerConfig,
    peer: &PeerTopics,
    tls: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> Result<Bridge> {
    let mut tls = (*tls).clone();
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    ensure!(
        tls.client_auth_cert_resolver.has_certs(),
        "MQTT 隧道要求设备证书"
    );
    let identity = Arc::new(DeviceIdentity {
        resolver: tls.client_auth_cert_resolver,
        selected: AtomicBool::new(false),
    });
    tls.client_auth_cert_resolver = identity.clone();
    let link = raw::Link::open(config, peer, Role::Client, || {}).await?;
    let (stream, link) = link.into_stream();
    let tls = timeout(
        HANDSHAKE_TIMEOUT,
        TlsConnector::from(Arc::new(tls)).connect(server_name, stream),
    )
    .await
    .context("MQTT 隧道服务端认证超时")??;
    ensure!(
        identity.selected.load(Ordering::Acquire),
        "MQTT 隧道未完成 ML-DSA-87 设备双向认证"
    );
    finish(tls.into(), link, peer.clone(), Role::Client).await
}

/// 等待设备接入并完成双向 TLS 验证，适用于无需额外业务授权的调用方
pub async fn accept(
    config: &BrokerConfig,
    peer: &PeerTopics,
    tls: Arc<ServerConfig>,
) -> Result<Bridge> {
    let (bridge, ()) = accept_authorized(config, peer, tls, |_| async { Ok(()) }).await?;
    Ok(bridge)
}

/// 在创建会话主题前检查经过双向 TLS 验证的对端证书。
pub async fn accept_authorized<T, F>(
    config: &BrokerConfig,
    peer: &PeerTopics,
    tls: Arc<ServerConfig>,
    authorize: impl FnOnce(&CertificateDer<'static>) -> F,
) -> Result<(Bridge, T)>
where
    F: Future<Output = Result<T>>,
{
    accept_authorized_observed(config, peer, tls, authorize, |_| {}).await
}

/// 执行设备授权并报告实际到达的接入阶段，以定位中断位置。
pub async fn accept_authorized_observed<T, F>(
    config: &BrokerConfig,
    peer: &PeerTopics,
    tls: Arc<ServerConfig>,
    authorize: impl FnOnce(&CertificateDer<'static>) -> F,
    observe: impl Fn(AcceptStage) + Clone + Send + 'static,
) -> Result<(Bridge, T)>
where
    F: Future<Output = Result<T>>,
{
    let mut tls = (*tls).clone();
    tls.max_early_data_size = 0;
    tls.send_half_rtt_data = false;
    tls.send_tls13_tickets = 0;
    let broker_ready = observe.clone();
    let mut link = raw::Link::open(config, peer, Role::Server, move || {
        broker_ready(AcceptStage::BootstrapSubscription);
    })
    .await?;
    observe(AcceptStage::WaitingForPeer);
    link.wait_for_peer().await?;
    let (stream, link) = link.into_stream();
    observe(AcceptStage::DeviceTls);
    let tls = timeout(
        HANDSHAKE_TIMEOUT,
        TlsAcceptor::from(Arc::new(tls)).accept(stream),
    )
    .await
    .context("MQTT 隧道客户端认证超时")??;
    let tls = tls.into();
    let certificates = peer_certificates(&tls)?;
    observe(AcceptStage::DeviceAuthorization);
    let authorized = timeout(HANDSHAKE_TIMEOUT, authorize(&certificates[0]))
        .await
        .context("确认 MQTT 隧道设备授权超时")??;
    let alpn_protocol = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    observe(AcceptStage::SessionTopics);
    let stream = session::start(tls, link, peer.clone(), Role::Server).await?;
    Ok((
        Bridge {
            stream,
            peer_certificates: certificates,
            alpn_protocol,
        },
        authorized,
    ))
}

async fn finish(
    tls: TlsStream<DuplexStream>,
    link: raw::Transport,
    peer: PeerTopics,
    role: Role,
) -> Result<Bridge> {
    let peer_certificates = peer_certificates(&tls)?;
    let alpn_protocol = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let stream = session::start(tls, link, peer, role).await?;
    Ok(Bridge {
        stream,
        peer_certificates,
        alpn_protocol,
    })
}

// 在处理会话帧前确认端到端协商结果满足隧道要求
fn peer_certificates(tls: &TlsStream<DuplexStream>) -> Result<Vec<CertificateDer<'static>>> {
    let (_, state) = tls.get_ref();
    ensure!(
        state.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
            && state
                .negotiated_key_exchange_group()
                .map(|group| group.name())
                == Some(rustls::NamedGroup::MLKEM1024)
            && state.negotiated_cipher_suite().map(|suite| suite.suite())
                == Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
        "MQTT 隧道要求端到端 TLS 1.3、ML-KEM-1024 密钥交换和 AES-256-GCM"
    );
    let chain = state
        .peer_certificates()
        .filter(|chain| !chain.is_empty())
        .context("MQTT 隧道要求对端证书")?;
    tunnel_pki::validate_pqc_chain(chain).context("校验 MQTT 隧道对端证书链")?;
    Ok(chain.to_vec())
}
