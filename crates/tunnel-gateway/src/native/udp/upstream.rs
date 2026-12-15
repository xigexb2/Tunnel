//! 上游可使用工作中继或独立 UDP 套接字，两者复用会话限速、流量配额和回包预算。

use crate::{direct::Backend, relay::lifetime};
use anyhow::{Result, bail, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::Bytes;
use tunnel_protocol::{
    IO_TIMEOUT_SECS, Kind,
    frame::{Frame, MAX_UDP},
    proxy_protocol,
};
use tunnel_session::DeviceUse;
use tunnel_transport::{self as wire, udp_packet::Flow};

pub(super) enum Upload {
    Relay(wire::Out),
    Direct(Arc<UdpSocket>, Option<proxy_protocol::Header>),
}

pub(super) enum Download {
    Relay(wire::In, Bytes),
    Direct(Arc<UdpSocket>, Vec<u8>),
}

pub(super) struct Lease(Option<(DeviceUse, Instant)>);

impl Lease {
    /// 设备中继的两个方向共用证书截止时间。直连只由映射撤销和业务期限控制。
    pub(super) async fn cancelled(&self) {
        let Some((device, deadline)) = &self.0 else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = device.cancelled() => {}
            _ = sleep_until(*deadline) => {}
        }
    }
}

pub(super) fn split(
    target: Backend<UdpSocket>,
    flow: Flow,
    proxy: Option<proxy_protocol::Version>,
) -> Result<(Upload, Download, Lease)> {
    match target {
        Backend::Relay(bound) => {
            let bound = *bound;
            let deadline = Instant::now() + lifetime(bound.expires);
            let (out, input) = wire::split(bound.socket);
            Ok((
                Upload::Relay(out),
                Download::Relay(input, Bytes::new()),
                Lease(Some((bound.device_use, deadline))),
            ))
        }
        Backend::Direct(socket) => {
            let header = proxy
                .map(|version| proxy_protocol::encode(version, Kind::Udp, flow.peer, flow.local))
                .transpose()?;
            let socket = Arc::new(socket);
            Ok((
                Upload::Direct(socket.clone(), header),
                Download::Direct(socket, Vec::new()),
                Lease(None),
            ))
        }
    }
}

impl Upload {
    /// 入口队列保留隧道报文的类型字节，直连发送时移除它并按需加入 PROXY 头。
    pub(super) async fn send(&mut self, raw: Vec<u8>) -> Result<()> {
        match self {
            Self::Relay(out) => wire::write_data(out, raw).await,
            Self::Direct(socket, header) => {
                let Frame::Datagram(payload) = Frame::decode(&raw)? else {
                    bail!("原生 UDP 入口收到不匹配的数据帧");
                };
                let mut packet;
                let bytes = if let Some(header) = header {
                    let header = header.as_ref();
                    let len = header.len() + payload.len();
                    ensure!(len <= MAX_UDP, "UDP PROXY 数据报超长");
                    packet = Vec::with_capacity(len);
                    packet.extend_from_slice(header);
                    packet.extend_from_slice(payload);
                    packet.as_slice()
                } else {
                    payload
                };
                let sent =
                    timeout(Duration::from_secs(IO_TIMEOUT_SECS), socket.send(bytes)).await??;
                ensure!(sent == bytes.len(), "直连 UDP 数据报未完整发送");
                Ok(())
            }
        }
    }
}

impl Download {
    /// 借用当前帧或可复用的套接字缓冲区，允许长度为零的 UDP 响应。
    pub(super) async fn recv(&mut self) -> Result<Option<&[u8]>> {
        match self {
            Self::Relay(input, frame) => {
                let Some(raw) = wire::read_data(input).await? else {
                    return Ok(None);
                };
                *frame = raw;
                let Frame::Datagram(bytes) = Frame::decode(frame)? else {
                    bail!("原生 UDP 入口收到不匹配的数据帧");
                };
                Ok(Some(bytes))
            }
            Self::Direct(socket, buffer) => {
                if buffer.is_empty() {
                    buffer.resize(MAX_UDP, 0);
                }
                let len = socket.recv(buffer).await?;
                Ok(Some(&buffer[..len]))
            }
        }
    }
}
