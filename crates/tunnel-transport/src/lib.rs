#![deny(unsafe_code)]

//! WebSocket 负责封装，TLS 负责双向身份与传输保护

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::{Bytes, Message, protocol::WebSocketConfig};
use tunnel_pki::{self as pki, Identity};

pub mod bandwidth;
mod client_websocket;
pub mod device_key;
mod dialer;
pub mod http_stream;
mod listener;
pub use listener::{
    ListenerProbe, accept_tcp, bind_tcp, bind_tcp_listener, bind_udp, bind_udp_listener,
};

/// 只有业务访问入口允许按配置选择 HTTPS 双流
pub async fn connect_visitor(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    udp_session: bool,
    request: &tunnel_protocol::Request,
) -> Result<Socket> {
    if endpoint.starts_with("https+h1://")
        || endpoint.starts_with("http://")
        || endpoint.starts_with("http+h1://")
    {
        http_stream::connect_h1(endpoint, path, tls).await
    } else if endpoint.starts_with("https://") || endpoint.starts_with("http+h2://") {
        let kind = match request {
            tunnel_protocol::Request::VisitManaged { kind, .. }
            | tunnel_protocol::Request::VisitManagedSource { kind, .. } => match kind {
                tunnel_protocol::managed_visitors::Kind::Tcp => "tcp",
                tunnel_protocol::managed_visitors::Kind::Udp => "udp",
                tunnel_protocol::managed_visitors::Kind::Stcp => "stcp",
                tunnel_protocol::managed_visitors::Kind::Sudp => "sudp",
                tunnel_protocol::managed_visitors::Kind::Xtcp => "xtcp",
            },
            _ => bail!("HTTP 双流入口仅支持业务访问"),
        };
        http_stream::connect(endpoint, path, tls, kind).await
    } else {
        connect_with_udp(endpoint, path, tls, udp_session).await
    }
}
mod oidc_token;
pub use client_websocket::{
    connect, connect_control, connect_p2p_backoff, connect_p2p_fallback, connect_p2p_prewarm,
    connect_p2p_visit, connect_with_udp, negotiate_bridge_control,
};
mod protocol_version;
pub use protocol_version::{
    PeerGenerationError, check_generation, generation_header, peer_generation,
};
mod token;
pub use dialer::{DialConfig, UpstreamProxy};
pub use token::{TransportToken, TransportTokenGate, TransportTokenSnapshot, TransportTokenStatus};

/// 客户端连接配置将一代 TLS 身份与独立传输口令绑定
#[derive(Clone)]
pub struct ClientConnector {
    tls: TlsConnector,
    token: TransportToken,
    dialer: dialer::Dialer,
}

impl ClientConnector {
    /// 共享当前设备证书和网关信任配置。
    pub fn tls_config(&self) -> Arc<rustls::ClientConfig> {
        self.tls.config().clone()
    }

    /// 检查当前连接工厂是否已使用指定口令。
    pub fn uses_transport_token(&self, token: &TransportToken) -> bool {
        self.token == *token
    }

    /// 存在上行规则时不向任意 XTCP 对端发送直连报文
    pub fn uses_upstream_proxy(&self) -> bool {
        self.dialer.uses_upstream_proxy()
    }
}
use tunnel_protocol::{
    IO_TIMEOUT_SECS, MAX_FRAME,
    binary::{self, envelope, message::WireMessage},
    frame::Frame,
};

mod relay_transport;
mod socket;
pub mod udp_packet;
mod ws_byte_stream;
pub use relay_transport::{
    BridgeClient, BridgeHandle, BridgeServer, BridgeStreamKind, KcpIo, MultiplexServer, QuicStream,
    RelayClientTuning, RelayConnector, RelayFeatures, RelayTransportTuning, kcp_config,
    kcp_listener, kcp_listener_with_tuning, quic_server_config, quic_server_config_with_tuning,
    read_relay_features, tune_relay_tcp, write_relay_features,
};
pub use socket::Socket;
pub use ws_byte_stream::WsByteStream;

/// 可在线程间移交且无需固定地址的异步双工承载
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Out = SplitSink<Socket, Message>;
pub type In = SplitStream<Socket>;

/// 使 WebSocket 帧和消息共用协议大小上限，并限制写入缓冲
pub fn limits() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(16 * 1024)
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME))
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_FRAME * 3)
}

/// 每一代身份构建一次 TLS 配置，同代连接仅共享配置引用。
pub fn connector(
    root: &str,
    id: &Identity,
    token: &TransportToken,
    dial: &DialConfig,
) -> Result<ClientConnector> {
    Ok(ClientConnector {
        tls: TlsConnector::from(Arc::new(pki::client_tls(root, Some(id))?)),
        token: token.clone(),
        dialer: dialer::Dialer::new(dial)?,
    })
}

/// 套接字选项用于降低延迟，系统拒绝设置时仍继续连接。
pub fn tune_tcp(tcp: &TcpStream) {
    if let Err(error) = tcp.set_nodelay(true) {
        tracing::debug!(%error, "无法设置 TCP_NODELAY");
    }
}

/// 对已绑定协议的消息分配帧序号，在单次协议 I/O 期限内提交并刷新
pub async fn send<T: WireMessage>(socket: &mut Socket, value: &T) -> Result<()> {
    let payload = binary::encode(value)?;
    let protocol = socket.protocol.context("套接字未绑定隧道协议")?;
    let frame = envelope::encode(protocol, socket.sent, value.command(), &payload)?;
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        socket.feed(Message::Binary(frame.into())).await?;
        // 入队后的帧已占用序号，刷新等待被取消时也保持发送顺序。
        socket.sent = socket.sent.wrapping_add(1);
        socket.flush().await
    })
    .await??;
    Ok(())
}

/// 在单次协议 I/O 期限内读取控制消息，关闭、超时或线协议不符时返回错误
pub async fn receive<T: WireMessage>(socket: &mut Socket) -> Result<T> {
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), control_value(socket))
        .await
        .context("控制消息超时")??
        .context("控制连接已结束")
}

/// 由调用者设置信令期限，正常关闭返回空值。
pub async fn control_value<T: WireMessage>(socket: &mut Socket) -> Result<Option<T>> {
    let protocol = socket.protocol.context("套接字未绑定隧道协议")?;
    while let Some(message) = socket.next().await {
        match message? {
            Message::Binary(bytes) => {
                let (command, payload) = envelope::decode(&bytes, protocol, socket.received)?;
                let value: T = binary::decode(payload)?;
                ensure!(value.command() == command, "隧道帧命令与消息不匹配");
                socket.received = socket.received.wrapping_add(1);
                return Ok(Some(value));
            }
            Message::Ping(_) | Message::Pong(_) => socket.flush().await?,
            Message::Close(_) => return Ok(None),
            _ => bail!("控制帧类型错误"),
        }
    }
    Ok(None)
}

pub fn protocol_for_path(path: &str) -> envelope::Protocol {
    match path {
        tunnel_protocol::CONTROL => envelope::Protocol::Control,
        tunnel_protocol::RELAY => envelope::Protocol::Relay,
        _ => envelope::Protocol::Visitor,
    }
}

pub fn split(socket: Socket) -> (Out, In) {
    socket.split()
}

/// 控制通道由服务端单向发命令，收到关闭或检测到断线时立即退出。
pub async fn control_peer(socket: &mut Socket) -> Result<bool> {
    match socket.next().await.transpose()? {
        Some(Message::Ping(_) | Message::Pong(_)) => {
            socket.flush().await?;
            Ok(true)
        }
        None | Some(Message::Close(_)) => Ok(false),
        _ => bail!("控制通道不接收客户端数据"),
    }
}

pub async fn read_data(input: &mut In) -> Result<Option<Bytes>> {
    while let Some(message) = input.next().await {
        match message? {
            Message::Binary(bytes) => return Ok(Some(bytes)),
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => return Ok(None),
            _ => bail!("数据帧类型错误"),
        }
    }
    Ok(None)
}

pub async fn write_data(output: &mut Out, data: impl Into<Bytes>) -> Result<()> {
    let data = data.into();
    ensure!(data.len() <= MAX_FRAME, "数据帧过大");
    timeout(
        Duration::from_secs(IO_TIMEOUT_SECS),
        output.send(Message::Binary(data)),
    )
    .await??;
    Ok(())
}

/// TCP 半关闭由专用帧表示，两个方向独立转发。
pub async fn tcp_bridge(socket: Socket, tcp: TcpStream) -> Result<()> {
    tcp_bridge_metered(socket, tcp, |_| {}, |_| {}).await
}

/// 只统计已经成功交给另一侧的字节，不含隧道帧头。
pub async fn tcp_bridge_metered(
    socket: Socket,
    tcp: TcpStream,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
) -> Result<()> {
    let (rd, wr) = tcp.into_split();
    stream_bridge_metered(socket, rd, wr, uploaded, downloaded).await
}

/// 将流的读写两侧映射为 TCP 数据帧和半关闭帧
pub async fn stream_bridge_metered(
    socket: Socket,
    rd: impl AsyncRead + Unpin + Send,
    wr: impl AsyncWrite + Unpin + Send,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
) -> Result<()> {
    stream_bridge(socket, rd, wr, uploaded, downloaded, None, |_, _| {
        std::future::ready(Ok(()))
    })
    .await
}

/// 原生 TCP 桥接同时应用映射总限速和逐连接限速
pub async fn tcp_bridge_limited<F>(
    socket: Socket,
    tcp: &mut TcpStream,
    bandwidth: bandwidth::ConnectionBandwidth<'_>,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
    before_write: impl Fn(usize, bool) -> F + Send + Sync,
) -> Result<()>
where
    F: Future<Output = Result<()>> + Send,
{
    let (rd, wr) = tcp.split();
    stream_bridge(
        socket,
        rd,
        wr,
        uploaded,
        downloaded,
        Some(bandwidth),
        before_write,
    )
    .await
}

/// 网关主动撤销连接时立即释放套接字，避免残留业务流占用已释放的端口。
pub fn reset_tcp_on_drop(tcp: &TcpStream) -> std::io::Result<()> {
    socket2::SockRef::from(tcp).set_linger(Some(std::time::Duration::ZERO))
}

async fn stream_bridge<F>(
    socket: Socket,
    mut rd: impl AsyncRead + Unpin + Send,
    mut wr: impl AsyncWrite + Unpin + Send,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
    bandwidth: Option<bandwidth::ConnectionBandwidth<'_>>,
    before_write: impl Fn(usize, bool) -> F + Send + Sync,
) -> Result<()>
where
    F: Future<Output = Result<()>> + Send,
{
    let (mut out, mut input) = split(socket);
    let (mut ingress, mut egress) = match bandwidth {
        Some(bandwidth) => (Some(bandwidth.ingress), Some(bandwidth.egress)),
        None => (None, None),
    };
    let upload = async {
        let mut buffer = [0; tunnel_protocol::frame::MAX_TCP];
        loop {
            let len = rd.read(&mut buffer).await.context("读取本地 TCP")?;
            let frame = if len == 0 {
                Frame::HalfClose
            } else {
                if let Some(ingress) = &mut ingress {
                    ingress.acquire(len as u64).await?;
                }
                before_write(len, true).await?;
                Frame::Tcp(&buffer[..len])
            };
            write_data(&mut out, frame.encode()).await?;
            if len == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            uploaded(len);
        }
    };
    let download = async {
        loop {
            let bytes = read_data(&mut input).await?.ok_or_else(|| {
                anyhow!(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "未收到半关闭帧"
                ))
            })?;
            match Frame::decode(&bytes)? {
                Frame::Tcp(bytes) => {
                    if let Some(egress) = &mut egress {
                        egress.acquire(bytes.len() as u64).await?;
                    }
                    before_write(bytes.len(), false).await?;
                    timeout(Duration::from_secs(IO_TIMEOUT_SECS), wr.write_all(bytes))
                        .await?
                        .context("写入本地 TCP")?;
                    downloaded(bytes.len());
                }
                Frame::HalfClose => {
                    wr.shutdown().await.context("关闭本地 TCP 写侧")?;
                    return Ok::<_, anyhow::Error>(());
                }
                Frame::Datagram(_) => bail!("TCP 连接不能接收 UDP 帧"),
            }
        }
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}
