//! 校验工作绑定回执，再连接已授权的业务目标。

use super::{DeviceLogCapture, ProxyTcp, RelayWork, expect_ready, udp};
use crate::relay_pool::RelayAccess;
use anyhow::{Result, ensure};
use std::{net::SocketAddr, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use tunnel_protocol::{Kind, Response, device_logs::Event, proxy_protocol};
use tunnel_transport as wire;

pub(super) async fn work(
    relay: &RelayAccess,
    binding: tunnel_protocol::snapshot::WorkBinding,
    target: SocketAddr,
    action: RelayWork,
    logs: &DeviceLogCapture,
) -> Result<()> {
    let mut socket = match bind(relay, binding).await {
        Ok(socket) => socket,
        Err(error) => {
            logs.record(Event::WorkRelayFailed);
            return Err(error);
        }
    };
    match action {
        RelayWork::Tcp(proxy) => {
            let tcp = match timeout(Duration::from_secs(5), open_tcp_target(target, proxy)).await {
                Ok(Ok(tcp)) => tcp,
                _ => {
                    logs.record(Event::WorkTargetUnavailable);
                    return wire::send(
                        &mut socket,
                        &Response::Error {
                            message: "目标连接失败".into(),
                        },
                    )
                    .await;
                }
            };
            wire::send(&mut socket, &Response::Ready).await?;
            wire::tcp_bridge(socket, tcp).await
        }
        RelayWork::Udp { session, proxy } => udp::provide(socket, target, session, proxy).await,
    }
}

async fn bind(
    relay: &RelayAccess,
    binding: tunnel_protocol::snapshot::WorkBinding,
) -> Result<wire::Socket> {
    let mut socket = relay.take().await?;
    wire::send(&mut socket, &binding.request()).await?;
    if let Some(expected) = binding.revision {
        let reply: Response = wire::receive(&mut socket).await?;
        ensure!(
            matches!(reply, Response::ChannelBound { ticket, revision }
                if ticket == binding.ticket && revision == expected),
            "工作连接的绑定确认与票据版本不符"
        );
        tracing::debug!(revision = expected.revision, "已绑定工作连接的配置版本");
    } else {
        expect_ready(&mut socket).await?;
    }
    Ok(socket)
}

async fn open_tcp_target(target: SocketAddr, proxy: Option<ProxyTcp>) -> Result<TcpStream> {
    let header = proxy
        .map(|metadata| {
            proxy_protocol::encode(
                metadata.version,
                Kind::Tcp,
                metadata.source,
                metadata.destination,
            )
        })
        .transpose()?;
    let mut tcp = TcpStream::connect(target).await?;
    wire::tune_tcp(&tcp);
    if let Some(header) = header {
        // 先完整写入协议头，随后才通知网关开始转发业务数据。
        tcp.write_all(header.as_ref()).await?;
    }
    Ok(tcp)
}
