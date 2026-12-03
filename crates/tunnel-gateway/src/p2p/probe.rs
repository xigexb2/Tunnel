//! UDP 探测要求已认证会话签发的票据，并用同长度挑战验证回程。

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU8, Ordering},
    },
};
use tokio::{net::UdpSocket, sync::oneshot};
use tunnel_protocol::p2p::{PROBE_LEN, parse_probe, probe_packet};
use tunnel_session::{P2pProbePair, P2pProbeStage};
use uuid::Uuid;

const MAX_REPLIES: u8 = 48;

#[derive(Default)]
pub(super) struct Probes(Mutex<HashMap<Uuid, PendingProbe>>);

pub(super) enum Received {
    Unrecognized,
    Accepted,
    Challenge([u8; PROBE_LEN]),
}

struct PendingProbe {
    source: IpAddr,
    challenge: Uuid,
    challenged: Option<SocketAddr>,
    replies: u8,
    ready: oneshot::Sender<SocketAddr>,
    progress: ProbeProgress,
}

pub(super) struct Probe {
    tickets: Arc<Probes>,
    pub(super) id: Uuid,
    pub(super) address: oneshot::Receiver<SocketAddr>,
    progress: ProbeProgress,
}

#[derive(Clone, Default)]
struct ProbeProgress(Arc<AtomicU8>);

impl ProbeProgress {
    fn record(&self, stage: P2pProbeStage) {
        self.0.store(stage as u8, Ordering::Relaxed);
    }

    fn stage(&self) -> P2pProbeStage {
        match self.0.load(Ordering::Relaxed) {
            stage if stage == P2pProbeStage::Confirmed as u8 => P2pProbeStage::Confirmed,
            stage if stage == P2pProbeStage::ChallengeUnconfirmed as u8 => {
                P2pProbeStage::ChallengeUnconfirmed
            }
            _ => P2pProbeStage::RequestMissing,
        }
    }
}

/// 协商取消后票据立即回收，诊断仍可读取此前观察的阶段。
pub(super) struct ProbePairProgress {
    visitor: ProbeProgress,
    provider: ProbeProgress,
}

impl ProbePairProgress {
    pub(super) fn new(visitor: &Probe, provider: &Probe) -> Self {
        Self {
            visitor: visitor.progress.clone(),
            provider: provider.progress.clone(),
        }
    }

    pub(super) fn snapshot(&self) -> P2pProbePair {
        P2pProbePair {
            visitor: self.visitor.stage(),
            provider: self.provider.stage(),
        }
    }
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
        let progress = ProbeProgress::default();
        self.entries().insert(
            id,
            PendingProbe {
                source: source.to_canonical(),
                challenge: Uuid::new_v4(),
                challenged: None,
                replies: 0,
                ready,
                progress: progress.clone(),
            },
        );
        Probe {
            tickets: self.clone(),
            id,
            address,
            progress,
        }
    }

    pub(super) fn received(&self, packet: &[u8], addr: SocketAddr) -> Received {
        let Some((id, nonce)) = parse_probe(packet) else {
            return Received::Unrecognized;
        };
        let mut entries = self.entries();
        let Some(entry) = entries.get_mut(&id) else {
            return Received::Unrecognized;
        };
        if addr.ip().to_canonical() != entry.source || addr.port() == 0 {
            return Received::Accepted;
        }
        if nonce.is_nil() {
            // 票据仅挑战第一个来源端口。少量重传可应对 UDP 丢包。
            if *entry.challenged.get_or_insert(addr) == addr && entry.replies < MAX_REPLIES {
                if entry.replies == 0 {
                    entry.progress.record(P2pProbeStage::ChallengeUnconfirmed);
                }
                entry.replies += 1;
                return Received::Challenge(probe_packet(id, entry.challenge));
            }
        } else if entry.challenged == Some(addr)
            && entry.challenge == nonce
            && let Some(entry) = entries.remove(&id)
        {
            entry.progress.record(P2pProbeStage::Confirmed);
            let _ = entry.ready.send(addr);
        }
        Received::Accepted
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
            if let Received::Challenge(reply) = self.received(&bytes[..length], peer)
                && let Err(error) = socket.send_to(&reply, peer).await
            {
                tracing::debug!(%error, "发送探测挑战失败");
            }
        }
    }
}
