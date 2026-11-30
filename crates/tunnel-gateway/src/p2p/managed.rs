//! 在已授权的 XTCP 信令上签发访问专用证书并发布提供端限速

use super::{Peer, lease, signal::send};
use anyhow::{Result, bail, ensure};
use tunnel_pki as pki;
use tunnel_protocol::{
    Request, Response,
    bandwidth::BandwidthLimits,
    p2p::{BandwidthPolicy, CandidateReport, ManagedPeer, TRUST_MAX, lease::Audience},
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
    authority: &pki::Issuer,
    peer: &mut Peer,
    id: Uuid,
    provider: bool,
    limit: i64,
) -> Result<Certificate> {
    send(&mut peer.socket, &Response::P2pRequestCertificate).await?;
    let Request::P2pCertificateRequest { csr } = wire::receive(&mut peer.socket).await? else {
        bail!("XTCP 签发请求格式无效");
    };
    let bytes = authority.issue_p2p(&csr, &peer.device.id, &id.to_string(), provider, limit)?;
    Ok(Certificate {
        fingerprint: pki::fingerprint(&bytes),
        bytes,
    })
}

pub(super) async fn pair<'a>(
    authority: &pki::Issuer,
    [visitor, provider]: [&mut Peer; 2],
    access_id: Uuid,
    addresses: [(std::net::SocketAddr, CandidateReport); 2],
    (limit, reuse): (i64, bool),
    bandwidth: Option<BandwidthPolicy>,
    lease_scope: Option<lease::PendingScope<'a, '_>>,
) -> Result<Option<lease::Session<'a>>> {
    let trust = authority.p2p_trust_anchor();
    ensure!(trust.len() <= TRUST_MAX, "XTCP 签发证书超出信令上限");
    let (visitor_cert, provider_cert) = tokio::try_join!(
        issue(authority, visitor, access_id, false, limit),
        issue(authority, provider, access_id, true, limit),
    )?;
    let [
        (visitor_address, visitor_report),
        (provider_address, provider_report),
    ] = addresses;
    let lease = lease_scope.map(|scope| {
        scope.bind(
            access_id,
            [
                visitor_cert.fingerprint.clone(),
                provider_cert.fingerprint.clone(),
            ],
        )
    });
    let visitor_profile = ManagedPeer {
        access_id,
        address: provider_address,
        report: provider_report,
        root: trust.to_vec(),
        certificate: visitor_cert.bytes,
        peer_fingerprint: provider_cert.fingerprint,
        policy: None,
        reuse,
        signed_lease: lease
            .as_ref()
            .map(|session| Box::new(session.offer(Audience::Visitor))),
    };
    let provider_profile = ManagedPeer {
        access_id,
        address: visitor_address,
        report: visitor_report,
        root: trust.to_vec(),
        certificate: provider_cert.bytes,
        peer_fingerprint: visitor_cert.fingerprint,
        policy: bandwidth,
        reuse,
        signed_lease: lease
            .as_ref()
            .map(|session| Box::new(session.offer(Audience::Provider))),
    };
    tokio::try_join!(
        ready(visitor, visitor_profile),
        ready(provider, provider_profile)
    )?;
    Ok(lease)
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
