//! 提供端在受确认的工作连接内转换目标协议。

use super::messages::{self, InputKind, Messages};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::oneshot,
    time::{Instant, sleep_until, timeout},
};
use tunnel_protocol::{
    Response,
    frame::MAX_UDP,
    target::{TargetProtocol, TargetSettings},
};
use tunnel_transport::{self as wire, Socket};

mod web;
mod websocket;

const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) async fn forward(
    socket: Socket,
    endpoint: &super::Endpoint,
    settings: &TargetSettings,
    kind: InputKind,
    trust: &str,
    source: Option<SocketAddr>,
) -> Result<()> {
    let protocol = settings.target_protocol.context("缺少跨协议目标类型")?;
    let idle = Duration::from_millis(u64::from(settings.idle_ms()));
    match protocol {
        TargetProtocol::Udp => udp(socket, endpoint, kind, idle).await,
        TargetProtocol::Tcp => tcp(socket, endpoint, kind, idle).await,
        TargetProtocol::Http | TargetProtocol::Https => {
            let target = web::Target::new(endpoint, protocol, settings, trust, source)?;
            target.http(socket, kind, idle).await
        }
        TargetProtocol::Ws | TargetProtocol::Wss => {
            let target = web::Target::new(endpoint, protocol, settings, trust, source)?;
            websocket::forward(socket, target, kind, idle).await
        }
    }
}

async fn udp(
    mut socket: Socket,
    endpoint: &super::Endpoint,
    kind: InputKind,
    idle: Duration,
) -> Result<()> {
    ensure!(
        matches!(kind, InputKind::Tcp),
        "跨协议 UDP 目标需要 TCP 入口"
    );
    let target = timeout(OPEN_TIMEOUT, endpoint.address()).await??;
    let udp = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    udp.connect(target).await?;
    wire::send(&mut socket, &Response::Ready).await?;
    let (mut out, input) = wire::split(socket);
    let mut input = Messages::new(input, kind);
    let mut socket_open = true;
    let mut deadline = Instant::now() + idle;
    let mut reply = vec![0; usize::from(u16::MAX)];
    loop {
        tokio::select! {
            _ = sleep_until(deadline) => break,
            incoming = input.next(), if socket_open => {
                match incoming? {
                    Some(payload) => { timeout(IO_TIMEOUT, udp.send(&payload)).await??; }
                    None => { socket_open = false; }
                }
                deadline = Instant::now() + idle;
            }
            received = udp.recv(&mut reply) => {
                let length = received?;
                if length <= MAX_UDP {
                    messages::send(&mut out, kind, &reply[..length]).await?;
                    if socket_open {
                        deadline = Instant::now() + idle;
                    }
                }
            }
        }
    }
    messages::finish(&mut out, kind).await
}

async fn tcp(
    mut socket: Socket,
    endpoint: &super::Endpoint,
    kind: InputKind,
    idle: Duration,
) -> Result<()> {
    ensure!(
        matches!(kind, InputKind::Udp),
        "跨协议 TCP 目标需要 UDP 入口"
    );
    wire::send(&mut socket, &Response::Ready).await?;
    let (mut out, input) = wire::split(socket);
    let mut input = Messages::new(input, kind);
    let mut reply = vec![0; MAX_UDP];
    // 入站 UDP 闲置时关闭实际 TCP 连接，保留中继以接收后续数据报。
    while let Some(first) = input.next().await? {
        let mut stream = timeout(OPEN_TIMEOUT, endpoint.connect_tcp()).await??;
        let (mut reader, mut writer) = stream.split();
        let (target_closed, mut target_eof) = oneshot::channel();
        let (input_stopped, mut stop_reading) = oneshot::channel();
        let upload = async {
            let mut payload = first;
            let keep_relay = loop {
                timeout(IO_TIMEOUT, writer.write_all(&payload)).await??;
                // 只在完整写入一个数据报后处理目标关闭，避免取消正在写入的负载
                let next = tokio::select! {
                    biased;
                    _ = &mut target_eof => break true,
                    next = timeout(idle, input.next()) => next,
                };
                match next {
                    Ok(Ok(Some(next))) => payload = next,
                    Ok(Ok(None)) => break false,
                    Ok(Err(error)) => return Err(error),
                    Err(_) => break true,
                }
            };
            writer.shutdown().await?;
            let _ = input_stopped.send(());
            Ok::<_, anyhow::Error>(keep_relay)
        };
        let download = async {
            loop {
                // 写入中继的帧完整发送后，才允许空闲回收或断开
                let len = tokio::select! {
                    biased;
                    _ = &mut stop_reading => break,
                    result = reader.read(&mut reply) => result?,
                };
                if len == 0 {
                    let _ = target_closed.send(());
                    break;
                }
                messages::send(&mut out, kind, &reply[..len]).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let (keep_relay, ()) = tokio::try_join!(upload, download)?;
        if !keep_relay {
            break;
        }
    }
    Ok(())
}
