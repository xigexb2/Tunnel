//! 在已授权的 XTCP 信令上签发访问专用证书并发布提供端限速

use super::{Peer, signal::send};
use anyhow::{Result, bail, ensure};
use tunnel_pki as pki;
use tunnel_protocol::{
    Request, Response,
    bandwidth::BandwidthLimits,
    p2p::{BandwidthPolicy, CandidateReport, ManagedPeer},
};
use tunnel_session::State;
use tunnel_transport as wire;
use uuid::Uuid;

pub(super) async fn limits(
    state: &State,
    owner: &str,
    path: &str,
    provider: &str,
) -> BandwidthLimits {
    let mut limits = state.route_bandwidth(owner, path).await.limits();
    let defaults = state.provider_bandwidth(provider).await.limits();
    limits.connection_ingress = limits.connection_ingress.or(defaults.ingress);
    limits.connection_egress = limits.connection_egress.or(defaults.egress);
    limits
}

pub(super) fn policy(owner: &str, path: &str, limits: BandwidthLimits) -> Option<BandwidthPolicy> {
    (limits != BandwidthLimits::default()).then(|| BandwidthPolicy {
        mapping: pki::fingerprint(format!("{owner}\0{path}").as_bytes()),
        limits,
    })
}

struct Certificate {
    bytes: Vec<u8>,
    fingerprint: String,
}

async fn issue(
    authority: &pki::P2pAuthority,
    peer: &mut Peer,
    id: Uuid,
    provider: bool,
    limit: i64,
) -> Result<Certificate> {
    send(&mut peer.socket, &Response::P2pRequestCertificate).await?;
    let Request::P2pCertificateRequest { csr } = wire::receive(&mut peer.socket).await? else {
        bail!("XTCP 签发请求格式无效");
    };
    let bytes = authority.issue(&csr, &peer.device.id, &id.to_string(), provider, limit)?;
    Ok(Certificate {
        fingerprint: pki::fingerprint(&bytes),
        bytes,
    })
}

pub(super) async fn pair(
    authority: &pki::P2pAuthority,
    [visitor, provider]: [&mut Peer; 2],
    access_id: Uuid,
    addresses: [(std::net::SocketAddr, CandidateReport); 2],
    (limit, reuse): (i64, bool),
    bandwidth: Option<BandwidthPolicy>,
) -> Result<()> {
    let (visitor_cert, provider_cert) = tokio::try_join!(
        issue(authority, visitor, access_id, false, limit),
        issue(authority, provider, access_id, true, limit),
    )?;
    let [
        (visitor_address, visitor_report),
        (provider_address, provider_report),
    ] = addresses;
    let visitor_profile = ManagedPeer {
        access_id,
        address: provider_address,
        report: provider_report,
        root: authority.root().to_vec(),
        certificate: visitor_cert.bytes,
        peer_fingerprint: provider_cert.fingerprint,
        policy: None,
        reuse,
    };
    let provider_profile = ManagedPeer {
        access_id,
        address: visitor_address,
        report: visitor_report,
        root: authority.root().to_vec(),
        certificate: provider_cert.bytes,
        peer_fingerprint: visitor_cert.fingerprint,
        policy: bandwidth,
        reuse,
    };
    tokio::try_join!(
        ready(visitor, visitor_profile),
        ready(provider, provider_profile)
    )?;
    Ok(())
}

async fn ready(peer: &mut Peer, profile: ManagedPeer) -> Result<()> {
    send(
        &mut peer.socket,
        &Response::P2pManagedPeer { peer: profile },
    )
    .await?;
    ensure!(
        matches!(wire::receive(&mut peer.socket).await?, Request::P2pReady),
        "XTCP 对端未就绪"
    );
    Ok(())
}
