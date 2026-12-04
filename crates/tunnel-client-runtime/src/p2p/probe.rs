//! 保留同一个 UDP 套接字给探测、预热和 QUIC 握手

use super::{identity::Identity, stun};
use anyhow::{Context, Result, bail, ensure};
use futures_util::future::join_all;
use std::{
    env,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{MissedTickBehavior, interval},
};
use tunnel_protocol::{
    Request, Response,
    p2p::{
        BandwidthPolicy, CandidateReport, PROBE_LEN, parse_probe, probe_packet, usable_alternate,
    },
};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;
use zeroize::Zeroizing;

const RETRY: Duration = Duration::from_millis(70);
const PUNCH: &[u8] = b"XP02";
const ASSISTED_ADDRESS: &str = "TUNNEL_P2P_ASSISTED_ADDRESS";
const MAX_OBSERVED_PORT_STEP: u16 = 8;
const PREDICTION_COUNT: u16 = 12;

pub(super) struct PeerCandidates {
    primary: SocketAddr,
    report: CandidateReport,
}

impl PeerCandidates {
    fn new(primary: SocketAddr, report: CandidateReport, ipv4: bool) -> Result<Self> {
        ensure!(
            primary.port() != 0
                && primary.is_ipv4() == ipv4
                && !primary.ip().is_unspecified()
                && !primary.ip().is_multicast(),
            "直连对端地址无效"
        );
        ensure!(
            [report.reflexive, report.assisted]
                .into_iter()
                .flatten()
                .all(|address| address.is_ipv4() == ipv4 && usable_alternate(address)),
            "直连附加候选地址无效"
        );
        Ok(Self { primary, report })
    }

    pub(super) fn addresses(&self) -> impl Iterator<Item = SocketAddr> {
        let reflexive = self
            .report
            .reflexive
            .filter(|address| *address != self.primary);
        let assisted = self
            .report
            .assisted
            .filter(|address| *address != self.primary && Some(*address) != reflexive);
        let predicted = self
            .predict_ports()
            .filter(move |address| Some(*address) != assisted);
        [Some(self.primary), reflexive, assisted]
            .into_iter()
            .flatten()
            .chain(predicted)
    }

    fn predict_ports(&self) -> impl Iterator<Item = SocketAddr> {
        // 同一 IPv4 的小幅端口变化可提供分配方向，并为并发映射保留有限余量。
        // 预测地址仍须完成 QUIC 双向认证，并通过本次访问的对端证书校验。
        let primary_port = self.primary.port();
        let observed = self.report.reflexive.filter(|address| {
            self.primary.is_ipv4()
                && address.ip() == self.primary.ip()
                && (1..=MAX_OBSERVED_PORT_STEP).contains(&address.port().abs_diff(primary_port))
        });
        observed.into_iter().flat_map(move |address| {
            (1..=PREDICTION_COUNT).filter_map(move |offset| {
                let port = if address.port() > primary_port {
                    address.port().checked_add(offset)?
                } else {
                    address.port().checked_sub(offset)?
                };
                let predicted = SocketAddr::new(address.ip(), port);
                usable_alternate(predicted).then_some(predicted)
            })
        })
    }

    pub(super) fn can_accept_rebound_ipv4(&self, source: SocketAddr) -> bool {
        // 只允许网关已验证的访问端 IPv4，目的相关的 NAT 可能改变源端口。
        matches!((self.primary, source), (SocketAddr::V4(primary), SocketAddr::V4(actual))
            if primary.ip() == actual.ip() && actual.port() != 0)
    }

    pub(super) fn observed_by(&self, address: SocketAddr) -> &'static str {
        if address == self.primary {
            "gateway"
        } else if Some(address) == self.report.reflexive {
            "stun"
        } else if Some(address) == self.report.assisted {
            "assisted"
        } else if self.predict_ports().any(|predicted| predicted == address) {
            "predicted_port"
        } else {
            "rebound_ipv4"
        }
    }
}

pub(super) struct Exchange {
    pub(super) udp: UdpSocket,
    pub(super) id: Uuid,
    pub(super) peer: PeerCandidates,
    pub(super) identity: Identity,
    pub(super) trust: Vec<u8>,
    pub(super) pin: Option<String>,
    pub(super) bandwidth: Option<BandwidthPolicy>,
    pub(super) reuse: bool,
    pub(super) lease: Option<super::lease::Verifier>,
}

pub(super) async fn exchange(
    control: &mut Socket,
    root: &str,
    local: &tunnel_device_identity::ActiveIdentity,
    expected_path: Option<&str>,
    role: tunnel_protocol::p2p::lease::Audience,
) -> Result<Exchange> {
    let (endpoint, ticket, candidates) = match wire::receive(control).await? {
        Response::P2pProbe { endpoint, ticket } => (endpoint, ticket, false),
        Response::P2pProbeCandidates { endpoint, ticket } => (endpoint, ticket, true),
        Response::Error { message } => bail!("{message}"),
        _ => bail!("探测入口响应无效"),
    };
    ensure!(
        endpoint.port() != 0 && !endpoint.ip().is_unspecified() && !endpoint.ip().is_multicast(),
        "探测入口地址无效"
    );
    let bind = if endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let udp = UdpSocket::bind(bind)
        .await
        .context("绑定本地 XTCP 探测套接字")?;
    let request = probe_packet(ticket, Uuid::nil());
    let answer = challenge(&udp, endpoint, ticket, &request).await?;
    if candidates {
        udp.send_to(&answer, endpoint).await?;
        let report = CandidateReport {
            reflexive: stun::discover(&udp, endpoint.is_ipv4()).await,
            assisted: assisted_address(udp.local_addr()?.port(), endpoint.is_ipv4()),
        };
        wire::send(control, &Request::P2pCandidates { report }).await?;
    }
    let mut key = None;
    let (id, address, report, trust, pin, bandwidth, identity, reuse, lease) = loop {
        match receive_peer(control, &udp, endpoint, &answer).await? {
            Response::P2pRequestCertificate if key.is_none() => {
                let (private_key, csr) = tunnel_pki::make_csr(None)?;
                key = Some(Zeroizing::new(private_key));
                wire::send(control, &Request::P2pCertificateRequest { csr }).await?;
            }
            Response::P2pManagedPeer { peer } => {
                let key = key.context("缺少 XTCP 签发私钥")?;
                ensure!(peer.peer_fingerprint.len() == 43, "XTCP 对端指纹格式无效");
                tunnel_pki::verify_p2p_anchor(root, &peer.root)?;
                let lease = peer
                    .signed_lease
                    .map(|offer| {
                        super::lease::Verifier::bind(
                            *offer,
                            local,
                            peer.access_id,
                            expected_path,
                            (&peer.certificate, &peer.peer_fingerprint),
                            role,
                        )
                    })
                    .transpose()?;
                let identity = Identity::managed(&key, peer.certificate)?;
                break (
                    peer.access_id,
                    peer.address,
                    peer.report,
                    peer.root,
                    Some(peer.peer_fingerprint),
                    peer.policy,
                    identity,
                    peer.reuse,
                    lease,
                );
            }
            Response::Error { message } => bail!("{message}"),
            _ => bail!("直连对端响应无效"),
        }
    };
    Ok(Exchange {
        udp,
        id,
        peer: PeerCandidates::new(address, report, endpoint.is_ipv4())?,
        identity,
        trust,
        pin,
        bandwidth,
        reuse,
        lease,
    })
}

async fn receive_peer(
    control: &mut Socket,
    udp: &UdpSocket,
    endpoint: SocketAddr,
    answer: &[u8; PROBE_LEN],
) -> Result<Response> {
    let response = wire::receive(control);
    tokio::pin!(response);
    let mut clock = retry_clock();
    loop {
        tokio::select! {
            result = &mut response => return result,
            _ = clock.tick() => { udp.send_to(answer, endpoint).await?; }
        }
    }
}

fn assisted_address(port: u16, ipv4: bool) -> Option<SocketAddr> {
    let ip = env::var(ASSISTED_ADDRESS).ok()?.parse::<IpAddr>().ok()?;
    let address = SocketAddr::new(ip, port);
    (address.is_ipv4() == ipv4 && usable_alternate(address)).then_some(address)
}

fn retry_clock() -> tokio::time::Interval {
    let mut clock = interval(RETRY);
    clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
    clock
}

async fn challenge(
    udp: &UdpSocket,
    endpoint: SocketAddr,
    ticket: Uuid,
    request: &[u8; PROBE_LEN],
) -> Result<[u8; PROBE_LEN]> {
    let mut clock = retry_clock();
    let mut buffer = [0; 1500];
    loop {
        tokio::select! {
            _ = clock.tick() => { udp.send_to(request, endpoint).await?; }
            result = udp.recv_from(&mut buffer) => {
                let (length, source) = result?;
                if source == endpoint && let Some((id, answer)) = parse_probe(&buffer[..length])
                    && id == ticket && !answer.is_nil()
                {
                    return Ok(probe_packet(ticket, answer));
                }
            }
        }
    }
}

pub(super) async fn punch(socket: &UdpSocket, peers: &PeerCandidates) {
    let mut clock = retry_clock();
    loop {
        clock.tick().await;
        // 同轮探测所有已授权候选，任何一个发送失败都不影响其他地址。
        join_all(peers.addresses().map(|peer| socket.send_to(PUNCH, peer))).await;
    }
}
