//! 从 Quinn 接收批次中取出持有效票据的 XTCP 探测报文。

use super::{
    P2pIngress,
    probe::{Probes, Received},
};
use quinn::{
    AsyncUdpSocket, Runtime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tunnel_protocol::p2p::PROBE_LEN;

struct ProbeSocket {
    socket: Arc<dyn AsyncUdpSocket>,
    probes: Arc<Probes>,
}

impl P2pIngress {
    /// 在访问者 QUIC 的已绑定套接字上应答探测，保留报文目的 IP 作为回包源。
    pub fn share_quic_socket(
        &self,
        socket: UdpSocket,
        runtime: &dyn Runtime,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        if self.shared_listen != Some(socket.local_addr()?) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "XTCP 共用探测地址与访问者 QUIC 套接字不一致",
            ));
        }
        socket.set_nonblocking(true)?;
        let socket = runtime.wrap_udp_socket(socket)?;
        Ok(Arc::new(ProbeSocket {
            socket,
            probes: self.probes.clone(),
        }))
    }
}

impl fmt::Debug for ProbeSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProbeSocket")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl ProbeSocket {
    fn consume_probe(&self, bytes: &[u8], meta: &RecvMeta) -> bool {
        match self.probes.received(bytes, meta.addr) {
            Received::Unrecognized => false,
            Received::Accepted => true,
            Received::Challenge(challenge) => {
                let response = self.socket.try_send(&Transmit {
                    destination: meta.addr,
                    ecn: None,
                    contents: &challenge,
                    segment_size: None,
                    src_ip: meta.dst_ip,
                });
                if let Err(error) = response
                    && error.kind() != io::ErrorKind::WouldBlock
                {
                    tracing::debug!(%error, "发送共用端口探测挑战失败");
                }
                true
            }
        }
    }

    fn filter_batch(&self, buffer: &mut [u8], meta: &mut RecvMeta) {
        if meta.stride == 0 || (meta.stride != PROBE_LEN && meta.len % meta.stride != PROBE_LEN) {
            return;
        }
        let mut offset = 0;
        let mut retained = 0;
        while offset < meta.len {
            let end = offset + meta.stride.min(meta.len - offset);
            if !self.consume_probe(&buffer[offset..end], meta) {
                if retained != offset {
                    buffer.copy_within(offset..end, retained);
                }
                retained += end - offset;
            }
            offset = end;
        }
        meta.len = retained;
    }
}

impl AsyncUdpSocket for ProbeSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.socket.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let received = ready!(self.socket.poll_recv(cx, bufs, meta))?;
        for (buffer, meta) in bufs.iter_mut().zip(meta.iter_mut()).take(received) {
            self.filter_batch(buffer, meta);
        }
        // 保留批次数量，使 Quinn 把已消费的探测计入本轮处理预算。
        Poll::Ready(Ok(received))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}
