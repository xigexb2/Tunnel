#![deny(unsafe_code)]

//! WebSocket 负责封装，TLS 负责双向身份与传输保护

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Bytes, Message,
        client::IntoClientRequest,
        http::{HeaderValue, Uri, header::AUTHORIZATION},
        protocol::WebSocketConfig,
    },
};
use tunnel_pki::{self as pki, Identity};

pub mod bandwidth;
mod dialer;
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
    /// 存在上行规则时不向任意 XTCP 对端发送直连报文
    pub fn uses_upstream_proxy(&self) -> bool {
        self.dialer.uses_upstream_proxy()
    }
}
use tunnel_protocol::{IO_TIMEOUT_SECS, MAX_FRAME, SUBPROTOCOL, UDP_SESSION_HEADER, frame::Frame};

mod relay_transport;
pub use relay_transport::{
    KcpIo, QuicStream, RelayConnector, kcp_config, kcp_listener, quic_server_config,
};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Socket = WebSocketStream<Box<dyn Io>>;
pub type Out = SplitSink<Socket, Message>;
pub type In = SplitStream<Socket>;

pub fn limits() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(16 * 1024)
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME))
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_FRAME * 3)
}

/// 地址不接受用户信息、查询参数或明文协议
pub async fn connect(endpoint: &str, path: &str, tls: &ClientConnector) -> Result<Socket> {
    connect_with_udp(endpoint, path, tls, false).await
}

/// 仅为支持多数据报的控制或访问连接声明能力。
pub async fn connect_with_udp(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    udp_session: bool,
) -> Result<Socket> {
    Ok(connect_with_capabilities(
        endpoint,
        path,
        tls,
        Capabilities {
            udp_session,
            ..Capabilities::default()
        },
    )
    .await?
    .0)
}

/// 能力随已认证控制连接协商，存量客户端仍可接入。
pub async fn connect_control(
    endpoint: &str,
    tls: &ClientConnector,
    p2p: bool,
    proxy_protocol: bool,
) -> Result<Socket> {
    Ok(connect_with_capabilities(
        endpoint,
        tunnel_protocol::CONTROL,
        tls,
        Capabilities {
            udp_session: true,
            p2p,
            proxy_protocol,
            ..Capabilities::default()
        },
    )
    .await?
    .0)
}

/// 旧网关未确认流量自报能力时，访问者只收发原有直连信令。
pub async fn connect_p2p_visit(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    attempt: Option<&str>,
) -> Result<(Socket, bool)> {
    let caps = Capabilities {
        p2p_traffic: true,
        p2p_path_selection: true,
        p2p_attempt: attempt,
        ..Capabilities::default()
    };
    connect_with_capabilities(endpoint, path, tls, caps).await
}

/// 中继请求保留失败的直连尝试编号。
pub async fn connect_p2p_fallback(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    attempt: &str,
) -> Result<Socket> {
    let caps = Capabilities {
        p2p_attempt: Some(attempt),
        ..Capabilities::default()
    };
    Ok(connect_with_capabilities(endpoint, path, tls, caps)
        .await?
        .0)
}

#[derive(Default)]
struct Capabilities<'a> {
    udp_session: bool,
    proxy_protocol: bool,
    p2p: bool,
    p2p_traffic: bool,
    p2p_path_selection: bool,
    p2p_attempt: Option<&'a str>,
}

async fn connect_with_capabilities(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    caps: Capabilities<'_>,
) -> Result<(Socket, bool)> {
    let uri: Uri = format!("{endpoint}{path}").parse()?;
    ensure!(
        uri.scheme_str() == Some("wss")
            && uri.query().is_none()
            && uri.authority().is_some_and(|a| !a.as_str().contains('@')),
        "只支持合法的 wss 入口"
    );
    let host = uri.host().context("入口缺少主机")?.trim_matches(['[', ']']);
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let port = uri.port_u16().unwrap_or(443);
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        let tcp = tls
            .dialer
            .connect_tcp(host, port)
            .await
            .context("拨号 WSS 入口")?;
        tune_tcp(&tcp);
        let secured = tls
            .tls
            .connect(name, tcp)
            .await
            .context("建立入口 TLS 会话")?;
        let stream: Box<dyn Io> = Box::new(secured);
        upgrade_with_capabilities(&uri, stream, &tls.token, caps).await
    })
    .await
    .context("入口连接超时")?
}

async fn upgrade_client(uri: &Uri, stream: Box<dyn Io>, token: &TransportToken) -> Result<Socket> {
    Ok(
        upgrade_with_capabilities(uri, stream, token, Capabilities::default())
            .await?
            .0,
    )
}

async fn upgrade_with_capabilities(
    uri: &Uri,
    stream: Box<dyn Io>,
    token: &TransportToken,
    caps: Capabilities<'_>,
) -> Result<(Socket, bool)> {
    let mut request = uri.to_string().into_client_request()?;
    request.headers_mut().insert(AUTHORIZATION, token.header());
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    if caps.udp_session {
        request
            .headers_mut()
            .insert(UDP_SESSION_HEADER, HeaderValue::from_static("1"));
    }
    if caps.proxy_protocol {
        request.headers_mut().insert(
            tunnel_protocol::proxy_protocol::CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if uri.path() == tunnel_protocol::CONTROL {
        request.headers_mut().insert(
            tunnel_protocol::ROTATION_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if caps.p2p {
        request.headers_mut().insert(
            tunnel_protocol::p2p::CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if caps.p2p_traffic {
        request.headers_mut().insert(
            tunnel_protocol::p2p::TRAFFIC_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if caps.p2p_path_selection {
        request.headers_mut().insert(
            tunnel_protocol::p2p::PATH_SELECTION_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if let Some(attempt) = caps.p2p_attempt {
        request.headers_mut().insert(
            tunnel_protocol::p2p::ATTEMPT_HEADER,
            HeaderValue::from_str(attempt)?,
        );
    }
    let (ws, response) = client_async_with_config(request, stream, Some(limits())).await?;
    ensure!(
        response
            .headers()
            .get("sec-websocket-protocol")
            .is_some_and(|v| v == SUBPROTOCOL),
        "网关未确认原生协议版本"
    );
    let p2p_traffic = caps.p2p_traffic
        && response
            .headers()
            .get(tunnel_protocol::p2p::TRAFFIC_HEADER)
            .is_some_and(|value| value == "1");
    Ok((ws, p2p_traffic))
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

pub async fn send<T: Serialize>(socket: &mut Socket, value: &T) -> Result<()> {
    let payload = serde_json::to_vec(value)?;
    ensure!(payload.len() <= MAX_FRAME, "控制帧过大");
    timeout(
        Duration::from_secs(IO_TIMEOUT_SECS),
        socket.send(Message::Binary(payload.into())),
    )
    .await??;
    Ok(())
}

pub async fn receive<T: DeserializeOwned>(socket: &mut Socket) -> Result<T> {
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), control_value(socket))
        .await
        .context("控制消息超时")??
        .context("控制连接已结束")
}

/// 由调用者设置信令期限，正常关闭返回空值。
pub async fn control_value<T: DeserializeOwned>(socket: &mut Socket) -> Result<Option<T>> {
    while let Some(message) = socket.next().await {
        match message? {
            Message::Binary(bytes) => return Ok(Some(serde_json::from_slice(&bytes)?)),
            Message::Ping(_) | Message::Pong(_) => socket.flush().await?,
            Message::Close(_) => return Ok(None),
            _ => bail!("控制帧类型错误"),
        }
    }
    Ok(None)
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
    stream_bridge(socket, rd, wr, uploaded, downloaded, None).await
}

/// 原生 TCP 桥接同时应用映射总限速和逐连接限速
pub async fn tcp_bridge_limited(
    socket: Socket,
    tcp: TcpStream,
    limiter: &bandwidth::BandwidthLimiter,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
) -> Result<()> {
    let (rd, wr) = tcp.into_split();
    stream_bridge(socket, rd, wr, uploaded, downloaded, Some(limiter)).await
}

async fn stream_bridge(
    socket: Socket,
    mut rd: impl AsyncRead + Unpin + Send,
    mut wr: impl AsyncWrite + Unpin + Send,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
    limiter: Option<&bandwidth::BandwidthLimiter>,
) -> Result<()> {
    let (mut out, mut input) = split(socket);
    let (mut ingress, mut egress) = match limiter {
        Some(limiter) => {
            let bandwidth = limiter.connection();
            (Some(bandwidth.ingress), Some(bandwidth.egress))
        }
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
