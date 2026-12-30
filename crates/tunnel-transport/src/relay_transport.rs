//! QUIC 和 KCP 承载已有中继协商。每代设备证书管理独立连接。

mod bridge_streams;
mod carriers;
pub(super) mod compression;
mod features;
mod kcp_socket;
mod multiplex;
mod quic;
mod quic_stream;
mod stream_relay;
mod tuning;

use super::{
    ClientConnector, Socket,
    client_websocket::{connect_relay, upgrade_client},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context as PollContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Semaphore,
    time::{sleep, timeout},
};
use tokio_kcp::{KcpConfig, KcpListener, KcpNoDelayConfig, KcpStream};
use tokio_tungstenite::tungstenite::http::Uri;
use tunnel_protocol::RELAY;
pub use tunnel_protocol::relay_auth::RelayFeatures;

pub use bridge_streams::{BridgeClient, BridgeHandle, BridgeServer, BridgeStreamKind};
pub use features::{read_relay_features, write_relay_features};
use multiplex::MultiplexClient;
pub use multiplex::MultiplexServer;
use quic::QuicDialer;
pub use quic::{quic_server_config, quic_server_config_with_tuning};
pub use quic_stream::QuicStream;
pub use tuning::{RelayClientTuning, RelayTransportTuning, tune_relay_tcp};

/// 按设备证书代次保存中继协议、拨号预算和可复用的承载
pub struct RelayConnector {
    endpoint: String,
    tls: ClientConnector,
    mode: RelayMode,
    features: RelayFeatures,
    tuning: RelayClientTuning,
    multiplex: Option<MultiplexClient>,
}

enum RelayMode {
    Wss,
    Quic(QuicDialer),
    Kcp,
    TcpTls,
    WsTls,
}

impl RelayConnector {
    /// 每种协议和压缩组合的物理复用连接上限，含正在排空的 Yamux 连接
    pub const MAX_POOL_SIZE: u8 = 8;

    /// 使用默认中继能力和拨号参数创建连接器
    pub fn new(endpoint: &str, tls: &ClientConnector) -> Result<Self> {
        Self::with_features(endpoint, tls, RelayFeatures::default())
    }

    /// 应用指定中继能力，连接预算使用默认值
    pub fn with_features(
        endpoint: &str,
        tls: &ClientConnector,
        features: RelayFeatures,
    ) -> Result<Self> {
        Self::with_tuning(endpoint, tls, features, RelayClientTuning::default())
    }

    /// 按地址选择中继协议，解析和校验均在拨号前完成
    ///
    /// QUIC 使用原生子流，其他协议可按协商启用 Yamux
    pub fn with_tuning(
        endpoint: &str,
        tls: &ClientConnector,
        features: RelayFeatures,
        tuning: RelayClientTuning,
    ) -> Result<Self> {
        Self::with_pool(endpoint, tls, features, tuning, 0)
    }

    /// 在同一设备和中继配置内按实际传输压力选择承载，仅新业务可触发扩容
    ///
    /// 池大小为 0 或 1 时使用单个复用槽，超出上限时拒绝配置。无复用时仍按流独立拨号
    pub fn with_pool(
        endpoint: &str,
        tls: &ClientConnector,
        mut features: RelayFeatures,
        tuning: RelayClientTuning,
        pool_size: u8,
    ) -> Result<Self> {
        ensure!(pool_size <= Self::MAX_POOL_SIZE, "中继连接池超过上限");
        tuning.validate()?;
        tls.dialer.validate_relay(endpoint)?;
        let uri: Uri = endpoint.parse().context("无效中继地址")?;
        ensure!(
            uri.authority()
                .is_some_and(|authority| !authority.as_str().contains('@'))
                && matches!(uri.path(), "" | "/")
                && uri.query().is_none(),
            "中继地址不能包含用户信息、路径或查询参数"
        );
        let mode = match uri.scheme_str() {
            Some("wss") => RelayMode::Wss,
            Some("quic") => RelayMode::Quic(QuicDialer::new(tls, tuning, pool_size)?),
            Some("kcp") => RelayMode::Kcp,
            Some("tls") => RelayMode::TcpTls,
            Some("ws") => RelayMode::WsTls,
            _ => bail!("中继传输须使用 wss、quic、kcp、tls 或 ws"),
        };
        ensure!(
            matches!(mode, RelayMode::Wss) || uri.port_u16().is_some_and(|port| port != 0),
            "该中继传输必须指定有效端口"
        );
        if matches!(mode, RelayMode::Quic(_)) {
            features.multiplex = false;
        }
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            tls: tls.clone(),
            mode,
            features,
            tuning,
            multiplex: features
                .multiplex
                .then(|| MultiplexClient::new(tuning, pool_size)),
        })
    }

    /// 已复用物理连接的中继无需再预建等待工作票据的空闲子流。
    pub fn is_multiplexed(&self) -> bool {
        self.multiplex.is_some() || matches!(self.mode, RelayMode::Quic(_))
    }

    /// 在配置的整体拨号期限内建立或复用承载并交付工作流
    ///
    /// 调用方继续负责上传工作票据并等待网关确认，成功返回表示承载就绪
    pub async fn connect(&self) -> Result<Socket> {
        let budget = Duration::from_millis(u64::from(self.tuning.dial_timeout_ms));
        let socket = timeout(budget, async {
            if let Some(multiplex) = &self.multiplex {
                return multiplex
                    .open(|| self.dial(), self.features.compression)
                    .await;
            }
            self.dial().await
        })
        .await
        .context("数据中继连接超时")??;
        // 复用时底层套接字会移交给 Yamux，每条工作流都要保留自己的半关闭期限。
        if matches!(self.mode, RelayMode::Kcp) {
            return Ok(socket.with_half_close_idle(Duration::from_secs(u64::from(
                self.tuning.transport.kcp_idle_timeout_secs,
            ))));
        }
        Ok(socket)
    }

    async fn dial(&self) -> Result<Socket> {
        if matches!(self.mode, RelayMode::Wss) {
            return connect_relay(&self.endpoint, &self.tls, self.features, self.tuning).await;
        }
        let endpoint: Uri = self.endpoint.parse()?;
        let authority = endpoint.authority().context("中继缺少主机")?;
        let hostname = authority.host().trim_matches(['[', ']']);
        let port = endpoint.port_u16().context("中继缺少端口")?;
        let ws: Uri = format!("wss://{authority}{RELAY}").parse()?;
        if matches!(self.mode, RelayMode::TcpTls | RelayMode::WsTls) {
            return stream_relay::connect(
                &self.tls,
                &endpoint,
                hostname,
                port,
                self.features,
                self.tuning.transport.tcp_keepalive_secs,
            )
            .await;
        }
        let stream: Box<dyn super::Io> = match &self.mode {
            RelayMode::Kcp => {
                Box::new(dial_kcp(&self.tls, hostname, port, self.tuning.transport).await?)
            }
            RelayMode::Quic(dialer) => Box::new(dialer.stream(&self.tls, hostname, port).await?),
            RelayMode::Wss | RelayMode::TcpTls | RelayMode::WsTls => unreachable!(),
        };
        upgrade_client(&ws, stream, &self.tls.token, self.features).await
    }
}

async fn dial_kcp(
    tls: &ClientConnector,
    hostname: &str,
    port: u16,
    tuning: RelayTransportTuning,
) -> Result<tokio_rustls::client::TlsStream<KcpIo>> {
    let name = rustls::pki_types::ServerName::try_from(hostname.to_owned())?;
    let mut error = None;
    for address in tls.dialer.resolve(hostname, port).await? {
        let handshake = async {
            let local = tls.dialer.bind_address(address);
            let socket = kcp_socket::bind(local)
                .await
                .with_context(|| format!("绑定 KCP 源地址 {local}"))?;
            let stream =
                KcpStream::connect_with_socket(&kcp_config_with_tuning(tuning), socket, address)
                    .await?;
            tls.tls
                .connect(name.clone(), KcpIo::new(stream))
                .await
                .context("建立 KCP 中继 TLS")
        };
        match timeout(Duration::from_secs(3), handshake).await {
            Ok(Ok(tls)) => return Ok(tls),
            Ok(Err(reason)) => error = Some(reason),
            Err(reason) => error = Some(reason.into()),
        }
    }
    Err(error.unwrap_or_else(|| anyhow::anyhow!("中继地址解析为空")))
}

/// 在指定 UDP 地址使用默认传输参数监听 KCP
pub async fn kcp_listener(address: SocketAddr) -> Result<KcpListener> {
    kcp_listener_with_tuning(address, RelayTransportTuning::default()).await
}

/// 校验传输参数并绑定 UDP 套接字，再移交 KCP 监听器
pub async fn kcp_listener_with_tuning(
    address: SocketAddr,
    tuning: RelayTransportTuning,
) -> Result<KcpListener> {
    tuning.validate()?;
    let socket = bind_kcp_listener_socket(address).await?;
    Ok(KcpListener::from_socket(kcp_config_with_tuning(tuning), socket).await?)
}

/// 为独立和共享 KCP 监听统一设置 UDP 缓冲区及 Windows 对端错误隔离。
pub async fn bind_kcp_listener_socket(
    address: SocketAddr,
) -> std::io::Result<tokio::net::UdpSocket> {
    let socket = kcp_socket::bind(address).await?;
    crate::listener::configure_udp_listener(&socket)?;
    Ok(socket)
}

/// 返回 KCP 默认传输参数，用于沿用中继监听与拨号设置
pub fn kcp_config() -> KcpConfig {
    kcp_config_with_tuning(RelayTransportTuning::default())
}

fn kcp_config_with_tuning(tuning: RelayTransportTuning) -> KcpConfig {
    KcpConfig {
        mtu: tuning.kcp_mtu.into(),
        nodelay: KcpNoDelayConfig {
            nodelay: true,
            interval: 10,
            resend: 2,
            nc: false,
        },
        wnd_size: (128, 256),
        session_expire: Duration::from_secs(u64::from(tuning.kcp_idle_timeout_secs)),
        flush_write: true,
        flush_acks_input: true,
        stream: true,
        ..KcpConfig::default()
    }
}

/// 在 TLS 流释放时保留尚待确认的 KCP 数据，发送完毕后关闭底层会话。
pub struct KcpIo(Option<KcpStream>);

impl KcpIo {
    pub fn new(stream: KcpStream) -> Self {
        Self(Some(stream))
    }

    fn stream(&mut self) -> Pin<&mut KcpStream> {
        Pin::new(self.0.as_mut().expect("KCP 流在析构前始终存在"))
    }
}

impl AsyncRead for KcpIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream().poll_read(cx, buffer)
    }
}

impl AsyncWrite for KcpIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.stream().poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        self.stream().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        self.stream().poll_shutdown(cx)
    }
}

impl Drop for KcpIo {
    fn drop(&mut self) {
        static DRAIN_SLOTS: Semaphore = Semaphore::const_new(1024);
        let Some(stream) = self.0.take() else { return };
        if stream.session().kcp_socket().lock().can_close() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(permit) = DRAIN_SLOTS.try_acquire() else {
            return;
        };
        // 上游 KCP 的 flush 只提交待发队列。等待确认可保留 TCP 的最后一个数据帧和半关闭帧。
        runtime.spawn(async move {
            let _permit = permit;
            let _ = timeout(Duration::from_secs(2), async {
                while !stream.session().kcp_socket().lock().can_close() {
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
        });
    }
}
