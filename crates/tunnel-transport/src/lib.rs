#![forbid(unsafe_code)]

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
        http::{HeaderValue, Uri},
        protocol::WebSocketConfig,
    },
};
use tunnel_pki::{self as pki, Identity};
use tunnel_protocol::{IO_TIMEOUT_SECS, MAX_FRAME, SUBPROTOCOL, UDP_SESSION_HEADER, frame::Frame};

mod relay_transport;
pub use relay_transport::{KcpIo, QuicStream, RelayConnector, kcp_config, quic_server_config};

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
pub async fn connect(endpoint: &str, path: &str, tls: &TlsConnector) -> Result<Socket> {
    connect_with_udp(endpoint, path, tls, false).await
}

/// 仅为支持多数据报的控制或访问连接声明能力。
pub async fn connect_with_udp(
    endpoint: &str,
    path: &str,
    tls: &TlsConnector,
    udp_session: bool,
) -> Result<Socket> {
    connect_with_capabilities(endpoint, path, tls, udp_session, false).await
}

/// 能力随已认证控制连接协商，存量客户端仍可接入。
pub async fn connect_control(endpoint: &str, tls: &TlsConnector, p2p: bool) -> Result<Socket> {
    connect_with_capabilities(endpoint, tunnel_protocol::CONTROL, tls, true, p2p).await
}

async fn connect_with_capabilities(
    endpoint: &str,
    path: &str,
    tls: &TlsConnector,
    udp_session: bool,
    p2p: bool,
) -> Result<Socket> {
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
        let tcp = TcpStream::connect((host, port))
            .await
            .context("拨号 WSS 入口")?;
        tune_tcp(&tcp);
        let tls = tls.connect(name, tcp).await.context("建立入口 TLS 会话")?;
        let stream: Box<dyn Io> = Box::new(tls);
        upgrade_with_capabilities(&uri, stream, udp_session, p2p).await
    })
    .await
    .context("入口连接超时")?
}

async fn upgrade_client(uri: &Uri, stream: Box<dyn Io>, udp_session: bool) -> Result<Socket> {
    upgrade_with_capabilities(uri, stream, udp_session, false).await
}

async fn upgrade_with_capabilities(
    uri: &Uri,
    stream: Box<dyn Io>,
    udp_session: bool,
    p2p: bool,
) -> Result<Socket> {
    let mut request = uri.to_string().into_client_request()?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    if udp_session {
        request
            .headers_mut()
            .insert(UDP_SESSION_HEADER, HeaderValue::from_static("1"));
    }
    if uri.path() == tunnel_protocol::CONTROL {
        request.headers_mut().insert(
            tunnel_protocol::ROTATION_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if p2p {
        request.headers_mut().insert(
            tunnel_protocol::p2p::CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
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
    Ok(ws)
}

/// 每一代身份构建一次 TLS 配置，同代连接仅共享配置引用。
pub fn connector(root: &str, id: Option<&Identity>) -> Result<TlsConnector> {
    Ok(TlsConnector::from(Arc::new(pki::client_tls(root, id)?)))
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
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        while let Some(message) = socket.next().await {
            match message? {
                Message::Binary(bytes) => return Ok(serde_json::from_slice(&bytes)?),
                Message::Ping(_) | Message::Pong(_) => socket.flush().await?,
                _ => bail!("控制帧类型错误"),
            }
        }
        bail!("控制连接已结束")
    })
    .await
    .context("控制消息超时")?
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
    mut rd: impl AsyncRead + Unpin + Send,
    mut wr: impl AsyncWrite + Unpin + Send,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
) -> Result<()> {
    let (mut out, mut input) = split(socket);
    let upload = async {
        let mut buffer = [0; tunnel_protocol::frame::MAX_TCP];
        loop {
            let len = rd.read(&mut buffer).await.context("读取本地 TCP")?;
            let frame = if len == 0 {
                Frame::HalfClose
            } else {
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
