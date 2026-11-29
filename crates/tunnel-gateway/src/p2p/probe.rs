//! UDP 探测只接受经 WSS 签发的票据，并用同长度挑战验证回程

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{net::UdpSocket, sync::oneshot};
use tunnel_protocol::p2p::{PROBE_LEN, parse_probe, probe_packet};
use uuid::Uuid;

const MAX_REPLIES: u8 = 48;

#[derive(Default)]
pub(super) struct Probes(Mutex<HashMap<Uuid, PendingProbe>>);

struct PendingProbe {
    source: IpAddr,
    challenge: Uuid,
    challenged: Option<SocketAddr>,
    replies: u8,
    ready: oneshot::Sender<SocketAddr>,
}

pub(super) struct Probe {
    tickets: Arc<Probes>,
    pub(super) id: Uuid,
    pub(super) address: oneshot::Receiver<SocketAddr>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.tickets.entries().remove(&self.id);
    }
}

impl Probes {
    fn entries(&self) -> MutexGuard<'_, HashMap<Uuid, PendingProbe>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn issue(self: &Arc<Self>, source: IpAddr) -> Probe {
        let id = Uuid::new_v4();
        let (ready, address) = oneshot::channel();
        self.entries().insert(
            id,
            PendingProbe {
                source: source.to_canonical(),
                challenge: Uuid::new_v4(),
                challenged: None,
                replies: 0,
                ready,
            },
        );
        Probe {
            tickets: self.clone(),
            id,
            address,
        }
    }

    fn received(&self, packet: &[u8], addr: SocketAddr) -> Option<[u8; PROBE_LEN]> {
        let (id, nonce) = parse_probe(packet)?;
        let mut entries = self.entries();
        let entry = entries.get_mut(&id)?;
        if addr.ip().to_canonical() != entry.source || addr.port() == 0 {
            return None;
        }
        if nonce.is_nil() {
            // 票据仅挑战第一个来源端口。少量重传可应对 UDP 丢包。
            if *entry.challenged.get_or_insert(addr) == addr && entry.replies < MAX_REPLIES {
                entry.replies += 1;
                return Some(probe_packet(id, entry.challenge));
            }
        } else if entry.challenged == Some(addr)
            && entry.challenge == nonce
            && let Some(entry) = entries.remove(&id)
        {
            let _ = entry.ready.send(addr);
        }
        None
    }

    pub(super) async fn serve(&self, socket: UdpSocket) -> std::io::Result<()> {
        let mut bytes = [0; PROBE_LEN + 1];
        loop {
            let (length, peer) = match socket.recv_from(&mut bytes).await {
                Ok(packet) => packet,
                // Windows 对超出接收缓冲区的报文可能直接返回错误。
                Err(error) if error.raw_os_error() == Some(10040) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(error) => return Err(error),
            };
            if let Some(reply) = self.received(&bytes[..length], peer)
                && let Err(error) = socket.send_to(&reply, peer).await
            {
                tracing::debug!(%error, "发送探测挑战失败");
            }
        }
    }
}
