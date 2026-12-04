//! 从 UDP 监听读取内核保留的目的地址，并按同一地址回复。

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
};
use tokio::{io::Interest, net::UdpSocket};

mod options;

/// UDP 监听套接字，通配绑定时按平台读取实际接入地址。
pub struct PacketSocket {
    socket: UdpSocket,
    wildcard: Option<UdpSocketState>,
    local: SocketAddr,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
/// 使用源端和目的端共同标识数据报所属会话。
pub struct Flow {
    /// 发送数据报的来源。
    pub peer: SocketAddr,
    /// 系统保留的目的地址，不支持时为套接字的绑定地址。
    pub local: SocketAddr,
}

impl PacketSocket {
    /// 当前构建目标是否支持通配监听的目的地址查询。
    pub const WILDCARD_DESTINATION: bool = cfg!(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
    ));

    /// 绑定 UDP 端口并配置当前平台的地址元数据。
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = crate::bind_udp_listener(addr)?;
        let local = socket.local_addr()?;
        let wildcard = if local.ip().is_unspecified() && Self::WILDCARD_DESTINATION {
            Some(options::packet_info(&socket, local.is_ipv4())?)
        } else {
            None
        };
        Ok(Self {
            socket,
            wildcard,
            local,
        })
    }

    /// 读取单个数据报及来源和目的地址。
    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, Flow)> {
        let Some(state) = &self.wildcard else {
            let (len, peer) = self.socket.recv_from(buffer).await?;
            return Ok((
                len,
                Flow {
                    peer,
                    local: self.local,
                },
            ));
        };
        self.socket
            .async_io(Interest::READABLE, || {
                let mut input = [IoSliceMut::new(buffer)];
                let mut metadata = [RecvMeta::default()];
                let count = state.recv((&self.socket).into(), &mut input, &mut metadata)?;
                if count == 0 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                let packet = metadata[0];
                if packet.len != packet.stride {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let local = packet
                    .dst_ip
                    .map_or(self.local, |ip| SocketAddr::new(ip, self.local.port()));
                Ok((
                    packet.len,
                    Flow {
                        peer: packet.addr,
                        local,
                    },
                ))
            })
            .await
    }

    /// 优先使用原始接入地址把数据报回送来源端。
    pub async fn send(&self, data: &[u8], flow: Flow) -> io::Result<()> {
        let source = flow.local.ip();
        if let Some(state) = &self.wildcard
            && !source.is_unspecified()
            && !source.is_multicast()
            && !matches!(source, IpAddr::V4(ip) if ip.is_broadcast())
        {
            let result = self
                .socket
                .async_io(Interest::WRITABLE, || {
                    state.try_send(
                        (&self.socket).into(),
                        &Transmit {
                            destination: flow.peer,
                            ecn: None,
                            contents: data,
                            segment_size: None,
                            src_ip: Some(source),
                        },
                    )
                })
                .await;
            match result {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::AddrNotAvailable | io::ErrorKind::InvalidInput
                    ) =>
                {
                    // 部分地址可接收通配报文，却不能作为显式发送地址。
                }
                result => return result,
            }
        }
        self.socket.send_to(data, flow.peer).await?;
        Ok(())
    }
}
