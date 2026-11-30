//! 按工作中继协议统计网关已观测的连接和工作流

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::Relaxed},
};
use tunnel_protocol::relay_protocol::RelayProtocol;
use tunnel_transport::Socket;

#[derive(Default)]
pub struct RelayWorkMetrics([ProtocolMetrics; RelayProtocol::ALL.len()]);

#[derive(Default)]
struct ProtocolMetrics {
    waiting: AtomicUsize,
    bound: Arc<AtomicUsize>,
    yamux_carriers: AtomicUsize,
}

pub struct RelayWorkSnapshot {
    pub waiting: usize,
    pub bound: usize,
    pub yamux_carriers: usize,
}

impl RelayWorkMetrics {
    pub fn waiting(&self, protocol: RelayProtocol) -> RelayWorkPermit<'_> {
        RelayWorkPermit::new(&self.0[protocol as usize].waiting)
    }

    pub fn yamux_carrier(&self, protocol: RelayProtocol) -> RelayWorkPermit<'_> {
        RelayWorkPermit::new(&self.0[protocol as usize].yamux_carriers)
    }

    pub fn bind(&self, protocol: RelayProtocol, socket: Socket) -> Socket {
        socket.with_work_counter(self.0[protocol as usize].bound.clone())
    }

    pub fn snapshot(&self, protocol: RelayProtocol) -> RelayWorkSnapshot {
        let entry = &self.0[protocol as usize];
        RelayWorkSnapshot {
            waiting: entry.waiting.load(Relaxed),
            bound: entry.bound.load(Relaxed),
            yamux_carriers: entry.yamux_carriers.load(Relaxed),
        }
    }
}

pub struct RelayWorkPermit<'a>(&'a AtomicUsize);

impl<'a> RelayWorkPermit<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Relaxed);
        Self(counter)
    }
}

impl Drop for RelayWorkPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}
