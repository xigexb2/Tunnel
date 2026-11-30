//! QUIC 和 KCP 承载已有中继协商。每代设备证书管理独立连接。

mod kcp_socket;
mod stream_relay;

use super::{ClientConnector, Socket, connect, upgrade_client};
use anyhow::{Context, Result, bail, ensure};
use quinn::{
    Connection, Endpoint, RecvStream, SendStream, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as PollContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex, Semaphore},
    time::{sleep, timeout},
};
use tokio_kcp::{KcpConfig, KcpListener, KcpNoDelayConfig, KcpStream};
use tokio_tungstenite::tungstenite::http::Uri;
use tunnel_protocol::{IO_TIMEOUT_SECS, RELAY};

const QUIC_ALPN: &[u8] = b"xigexb-relay/1";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(IO_TIMEOUT_SECS);

pub struct RelayConnector {
    endpoint: String,
    tls: ClientConnector,
    mode: RelayMode,
}

enum RelayMode {
    Wss,
    Quic(QuicDialer),
    Kcp,
    TcpTls,
    WsTls,
}

struct QuicDialer {
    config: quinn::ClientConfig,
    peer: Mutex<Option<QuicPeer>>,
}

struct QuicPeer {
    _endpoint: Endpoint,
    connection: Connection,
}

impl RelayConnector {
    pub fn new(endpoint: &str, tls: &ClientConnector) -> Result<Self> {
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
            Some("quic") => {
                let mut crypto = (**tls.tls.config()).clone();
                crypto.alpn_protocols = vec![QUIC_ALPN.to_vec()];
                let mut config =
                    quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto)?));
                config.transport_config(quic_transport(false));
                RelayMode::Quic(QuicDialer {
                    config,
                    peer: Mutex::new(None),
                })
            }
            Some("kcp") => RelayMode::Kcp,
            Some("tls") => RelayMode::TcpTls,
            Some("ws") => RelayMode::WsTls,
            _ => bail!("中继传输须使用 wss、quic、kcp、tls 或 ws"),
        };
        ensure!(
            matches!(mode, RelayMode::Wss) || uri.port_u16().is_some_and(|port| port != 0),
            "该中继传输必须指定有效端口"
        );
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            tls: tls.clone(),
            mode,
        })
    }

    pub async fn connect(&self) -> Result<Socket> {
        if matches!(self.mode, RelayMode::Wss) {
            return connect(&self.endpoint, RELAY, &self.tls).await;
        }
        let endpoint: Uri = self.endpoint.parse()?;
        let authority = endpoint.authority().context("中继缺少主机")?;
        let hostname = authority.host().trim_matches(['[', ']']);
        let port = endpoint.port_u16().context("中继缺少端口")?;
        let ws: Uri = format!("wss://{authority}{RELAY}").parse()?;
        timeout(CONNECT_TIMEOUT, async {
            if matches!(self.mode, RelayMode::TcpTls | RelayMode::WsTls) {
                return stream_relay::connect(&self.tls, &endpoint, hostname, port).await;
            }
            let stream: Box<dyn super::Io> = match &self.mode {
                RelayMode::Kcp => Box::new(dial_kcp(&self.tls, hostname, port).await?),
                RelayMode::Quic(dialer) => {
                    Box::new(dialer.stream(&self.tls, hostname, port).await?)
                }
                RelayMode::Wss | RelayMode::TcpTls | RelayMode::WsTls => unreachable!(),
            };
            upgrade_client(&ws, stream, &self.tls.token).await
        })
        .await
        .context("数据中继连接超时")?
    }
}

async fn dial_kcp(
    tls: &ClientConnector,
    hostname: &str,
    port: u16,
) -> Result<tokio_rustls::client::TlsStream<KcpIo>> {
    let name = rustls::pki_types::ServerName::try_from(hostname.to_owned())?;
    let mut error = None;
    for address in tls.dialer.resolve(hostname, port).await? {
        let handshake = async {
            let local = tls.dialer.bind_address(address);
            let socket = kcp_socket::bind(local)
                .await
                .with_context(|| format!("绑定 KCP 源地址 {local}"))?;
            let stream = KcpStream::connect_with_socket(&kcp_config(), socket, address).await?;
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

impl QuicDialer {
    async fn stream(&self, tls: &ClientConnector, hostname: &str, port: u16) -> Result<QuicStream> {
        let connection = {
            let mut guard = self.peer.lock().await;
            if let Some(peer) = guard
                .as_ref()
                .filter(|peer| peer.connection.close_reason().is_none())
            {
                peer.connection.clone()
            } else {
                let peer = self.connect(tls, hostname, port).await?;
                let connection = peer.connection.clone();
                *guard = Some(peer);
                connection
            }
        };
        let (send, recv) = connection.open_bi().await.context("打开 QUIC 业务流")?;
        Ok(QuicStream::new(send, recv))
    }

    async fn connect(&self, tls: &ClientConnector, hostname: &str, port: u16) -> Result<QuicPeer> {
        let mut error = None;
        for address in tls.dialer.resolve(hostname, port).await? {
            let local = tls.dialer.bind_address(address);
            let result = async {
                let endpoint =
                    Endpoint::client(local).with_context(|| format!("绑定 QUIC 源地址 {local}"))?;
                let connecting = endpoint.connect_with(self.config.clone(), address, hostname)?;
                let connection = timeout(Duration::from_secs(3), connecting).await??;
                Ok::<_, anyhow::Error>(QuicPeer {
                    _endpoint: endpoint,
                    connection,
                })
            }
            .await;
            match result {
                Ok(peer) => return Ok(peer),
                Err(reason) => error = Some(reason),
            }
        }
        Err(error.unwrap_or_else(|| anyhow::anyhow!("中继地址解析为空")))
    }
}

pub fn quic_server_config(tls: &rustls::ServerConfig) -> Result<quinn::ServerConfig> {
    let mut crypto = tls.clone();
    crypto.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let mut server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));
    server.transport_config(quic_transport(true));
    Ok(server)
}

fn quic_transport(server: bool) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config
        .max_concurrent_uni_streams(0_u8.into())
        .max_concurrent_bidi_streams(if server { 256_u32.into() } else { 0_u32.into() })
        .max_idle_timeout(Some(Duration::from_secs(300).try_into().expect("有效超时")))
        .keep_alive_interval(if server {
            None
        } else {
            Some(Duration::from_secs(15))
        })
        .datagram_receive_buffer_size(None);
    Arc::new(config)
}

pub async fn kcp_listener(address: SocketAddr) -> Result<KcpListener> {
    let socket = kcp_socket::bind(address).await?;
    kcp_socket::configure_listener(&socket)?;
    Ok(KcpListener::from_socket(kcp_config(), socket).await?)
}

pub fn kcp_config() -> KcpConfig {
    KcpConfig {
        mtu: 1200,
        nodelay: KcpNoDelayConfig {
            nodelay: true,
            interval: 10,
            resend: 2,
            nc: false,
        },
        wnd_size: (128, 256),
        session_expire: Duration::from_secs(300),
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

pub struct QuicStream {
    send: SendStream,
    recv: RecvStream,
}

impl QuicStream {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buffer)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
