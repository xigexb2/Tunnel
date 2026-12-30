//! 已认证 XTCP 连接的身份、入口和协商能力。

use crate::control::ControlCapabilities;
use std::net::SocketAddr;
use tunnel_storage::Client;
use tunnel_transport::Socket;

pub(crate) struct Peer {
    pub(crate) socket: Socket,
    pub(crate) device: Client,
    pub(crate) certificate: String,
    pub(crate) expires: i64,
    pub(crate) source: SocketAddr,
    pub(crate) local_port: u16,
    pub(crate) candidates: bool,
    pub(crate) managed: bool,
    pub(crate) audit: bool,
    pub(crate) replay: bool,
    pub(crate) reuse: bool,
    pub(crate) signed_lease: bool,
    pub(crate) link_bandwidth: bool,
}

impl Peer {
    pub(crate) fn authenticated(
        socket: Socket,
        device: Client,
        certificate: String,
        (expires, source, local_port): (i64, SocketAddr, u16),
        capabilities: &ControlCapabilities,
    ) -> Self {
        Self {
            socket,
            device,
            certificate,
            expires,
            source,
            local_port,
            candidates: capabilities.p2p_candidates,
            managed: capabilities.p2p_managed,
            audit: capabilities.p2p_provider_audit,
            replay: capabilities.p2p_provider_replay,
            reuse: capabilities.p2p_reuse,
            signed_lease: capabilities.p2p_signed_lease,
            link_bandwidth: capabilities.p2p_link_bandwidth,
        }
    }
}
