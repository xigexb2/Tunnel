//! 汇总映射的 XTCP 协商结果、路径转换与撤销代次。

use super::{ActiveSession, Traffic};
use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicU64, Ordering},
};

#[derive(Clone, Copy)]
pub enum P2pFailure {
    Capacity,
    VisitorControl,
    ProviderControl,
    ProbeSignal,
    UdpProbe,
    CandidateAddress,
    PeerHandshake,
    LeaseAuthorization,
    CommitSignal,
}

impl P2pFailure {
    /// 供管理端展示的稳定代码，不携带证书或对端地址。
    pub const fn code(self) -> &'static str {
        match self {
            Self::Capacity => "capacity",
            Self::VisitorControl => "visitor_control",
            Self::ProviderControl => "provider_control",
            Self::ProbeSignal => "probe_signal",
            Self::UdpProbe => "udp_probe",
            Self::CandidateAddress => "candidate_address",
            Self::PeerHandshake => "peer_handshake",
            Self::LeaseAuthorization => "lease_authorization",
            Self::CommitSignal => "commit_signal",
        }
    }
}

#[derive(Clone, Copy)]
pub enum P2pPath {
    Direct,
    Relay,
}

impl P2pPath {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct P2pMetrics {
    pub active: u64,
    pub established: u64,
    pub failed: u64,
    pub fallback: u64,
    pub direct_to_relay: u64,
    pub relay_to_direct: u64,
    pub last_path: Option<P2pPath>,
    pub last_failure: Option<P2pFailure>,
}

#[derive(Default)]
pub(super) struct P2pObservation {
    active: AtomicU64,
    state: Mutex<ObservationState>,
}

#[derive(Default)]
struct ObservationState {
    generation: u64,
    snapshot: P2pMetrics,
}

impl P2pObservation {
    fn lock(&self) -> MutexGuard<'_, ObservationState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn snapshot(&self) -> P2pMetrics {
        let state = self.lock();
        P2pMetrics {
            active: self.active.load(Ordering::Relaxed),
            ..state.snapshot
        }
    }

    pub(super) fn last_path(&self) -> Option<P2pPath> {
        self.lock().snapshot.last_path
    }

    pub(super) fn clear(&self) {
        let mut state = self.lock();
        state.generation = state.generation.wrapping_add(1);
        state.snapshot.last_path = None;
        state.snapshot.last_failure = None;
    }
}

impl Traffic {
    /// 与本次接入一起保存，以便丢弃映射撤销后到达的结果。
    pub fn p2p_path_generation(&self) -> u64 {
        self.p2p.lock().generation
    }

    pub fn record_p2p_failure(&self, generation: u64, failure: P2pFailure) {
        let mut state = self.p2p.lock();
        if state.generation == generation {
            state.snapshot.failed = state.snapshot.failed.saturating_add(1);
            state.snapshot.last_failure = Some(failure);
        }
    }

    /// 只在网关提交路径且映射代次仍有效时进入直连统计。
    pub fn track_p2p(&self, generation: u64) -> Option<ActiveSession<'_>> {
        let mut state = self.p2p.lock();
        if state.generation != generation {
            return None;
        }
        let snapshot = &mut state.snapshot;
        if matches!(snapshot.last_path, Some(P2pPath::Relay)) {
            snapshot.relay_to_direct = snapshot.relay_to_direct.saturating_add(1);
        }
        snapshot.last_path = Some(P2pPath::Direct);
        snapshot.established = snapshot.established.saturating_add(1);
        self.p2p.active.fetch_add(1, Ordering::Relaxed);
        Some(ActiveSession(&self.p2p.active))
    }

    /// 只统计与一次已失败的直连协商匹配并成功就绪的中继。
    pub fn record_p2p_fallback(&self, generation: u64) {
        let mut state = self.p2p.lock();
        if state.generation == generation {
            let snapshot = &mut state.snapshot;
            if matches!(snapshot.last_path, Some(P2pPath::Direct)) {
                snapshot.direct_to_relay = snapshot.direct_to_relay.saturating_add(1);
            }
            snapshot.last_path = Some(P2pPath::Relay);
            snapshot.fallback = snapshot.fallback.saturating_add(1);
        }
    }
}
