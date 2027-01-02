//! 跟踪直连协商阶段，并在双方就绪后提交数据路径

use super::probe::ProbePairProgress;
use super::signal::{ControlIdentity, SIGNAL_TIMEOUT, authorize_lease, commit};
use super::{
    Access, Negotiation, P2pIngress, Peer, PendingProvider, candidates, lease, managed, traffic,
};
use anyhow::{Context, Result, ensure};
use std::net::SocketAddr;
use tokio::{sync::oneshot, time::timeout};
use tunnel_pki as pki;
use tunnel_protocol::{
    Kind, Response,
    p2p::{NEGOTIATION_BUDGET, SESSION_SECONDS},
    relay_protocol::RelayProtocol,
};
use tunnel_session::{ActiveLinkKind, ActiveLinkMetadata, P2pFailure, State};
use tunnel_storage::Mapping;
use uuid::Uuid;

impl P2pIngress {
    pub(super) async fn negotiate(
        &self,
        state: &State,
        mut visitor: Peer,
        endpoint: SocketAddr,
        mapping: Mapping,
        negotiation: &mut Negotiation<'_>,
    ) -> Result<()> {
        let id = Uuid::new_v4();
        let _cleanup = Access { ingress: self, id };
        negotiation.phase = P2pFailure::ProviderControl;
        let confirmed = crate::control::mapping_assignments::ready(state, &mapping).await?;
        let endpoint_visitor = negotiation.origin.is_some();
        let udp = negotiation.transport == Kind::Udp;
        let target = mapping.target.parse()?;
        let (wait, visitor_identity, provider_identity, provider_credential) = {
            let controls = state.controls.lock().await;
            let visitor_control = controls
                .get(&visitor.device.id)
                .filter(|control| {
                    control.certificate == visitor.certificate
                        && control.p2p
                        && !control.commands.is_closed()
                        && negotiation.origin.map_or(control.managed, |origin| {
                            !control.managed && control.generation == origin.generation
                        })
                })
                .context("访问者控制连接不支持直连或证书已更新")?;
            negotiation.phase = P2pFailure::ProviderControl;
            let provider = controls
                .get(&mapping.provider)
                .filter(|control| {
                    control.p2p
                        && (!udp || control.udp_session)
                        && crate::control::mapping_assignments::current(control, confirmed)
                })
                .context("提供端未上线或不支持直连")?;
            let visitor_identity = ControlIdentity {
                device: visitor.device.id.clone(),
                certificate: visitor.certificate.clone(),
                generation: visitor_control.generation,
            };
            let provider_identity = ControlIdentity {
                device: mapping.provider.clone(),
                certificate: provider.certificate.clone(),
                generation: provider.generation,
            };
            let (ready, wait) = oneshot::channel();
            self.pending().insert(
                id,
                PendingProvider {
                    device: provider_identity.device.clone(),
                    certificate: provider_identity.certificate.clone(),
                    generation: provider_identity.generation,
                    ready,
                },
            );
            let command = match negotiation.transport {
                Kind::Tcp => Response::OpenP2p {
                    access_id: id,
                    target,
                },
                Kind::Udp => Response::OpenP2pUdp {
                    access_id: id,
                    target,
                },
            };
            provider
                .commands
                .try_send(command)
                .context("提供端控制队列繁忙")?;
            (
                wait,
                visitor_identity,
                provider_identity,
                provider.identity_generation,
            )
        };
        let (mut provider, bandwidth, limit, mut lease, peer_address) = timeout(NEGOTIATION_BUDGET, async {
            negotiation.phase = P2pFailure::ProbeSignal;
            let mut visitor_probe = self.probes.issue(visitor.source.ip());
            candidates::request(&mut visitor, endpoint, visitor_probe.id).await?;
            negotiation.phase = P2pFailure::ProviderControl;
            let mut provider = wait.await.context("提供端未接受直连")?;
            negotiation.phase = P2pFailure::ProbeSignal;
            let mut provider_probe = self.probes.issue(provider.source.ip());
            candidates::request(&mut provider, endpoint, provider_probe.id).await?;
            negotiation.phase = P2pFailure::UdpProbe;
            negotiation.probe = Some(ProbePairProgress::new(&visitor_probe, &provider_probe));
            let probing = async {
                Ok::<_, anyhow::Error>(tokio::try_join!(
                    &mut visitor_probe.address,
                    &mut provider_probe.address
                )?)
            };
            let ((visitor_addr, provider_addr), visitor_report, provider_report) = tokio::try_join!(
                probing,
                candidates::receive(&mut visitor),
                candidates::receive(&mut provider),
            )?;
            // 同一公网地址后的两个 socket 仍须有各自独立的来源端口。
            negotiation.phase = P2pFailure::CandidateCollision;
            ensure!(
                visitor_addr != provider_addr,
                "两端探测结果指向同一地址和端口"
            );
            negotiation.phase = P2pFailure::CandidateFamilyMismatch;
            ensure!(
                visitor_addr.is_ipv4() == provider_addr.is_ipv4(),
                "两端候选地址的 IP 族不同"
            );
            negotiation.phase = P2pFailure::PeerHandshake;
            let (visitor_report, provider_report) = if visitor.candidates && provider.candidates {
                (
                    Some(
                        self.candidates
                            .select(&visitor, visitor_addr, visitor_report),
                    ),
                    Some(
                        self.candidates
                            .select(&provider, provider_addr, provider_report),
                    ),
                )
            } else {
                (None, None)
            };
            let bandwidth =
                managed::limits(state, negotiation.owner, &mapping.path, &mapping.provider).await;
            let policy = managed::policy(negotiation.owner, &mapping.path, bandwidth);
            let authority = self
                .authority
                .as_ref()
                .filter(|_| visitor.managed && provider.managed)
                .context("XTCP 直连要求网关签发双向证书")?;
            let limit = visitor
                .expires
                .min(provider.expires)
                .min(authority.expires_at())
                .min(pki::now() + SESSION_SECONDS);
            let peers = [visitor_identity.clone(), provider_identity.clone()];
            authorize_lease(state, &peers, limit).await?;
            let reuse = negotiation.reuse && provider.reuse && provider.audit;
            ensure!(!negotiation.prewarm || reuse, "提供端未协商 XTCP 预热");
            let signer = self
                .lease_signer
                .as_ref()
                .filter(|_| visitor.signed_lease && provider.signed_lease)
                .context("XTCP 直连要求双方支持签名租约")?;
            let lease_scope = lease::PendingScope {
                signer,
                owner: negotiation.owner,
                path: negotiation.wire_path,
                revision: negotiation.origin.map_or(mapping.applied_revision.unwrap_or(0), |origin| origin.revision),
                peers: &peers,
            };
            let lease = managed::pair(
                authority,
                [&mut visitor, &mut provider],
                id,
                [
                    (visitor_addr, visitor_report.unwrap_or_default()),
                    (provider_addr, provider_report.unwrap_or_default()),
                ],
                (limit, reuse),
                policy,
                lease_scope,
            )
            .await?;
            Ok::<_, anyhow::Error>((provider, bandwidth, limit, lease, visitor_addr))
        })
        .await??;
        let peers = [visitor_identity, provider_identity];
        negotiation.phase = P2pFailure::LeaseAuthorization;
        let expires_at = timeout(SIGNAL_TIMEOUT, authorize_lease(state, &peers, limit)).await??;
        negotiation.phase = P2pFailure::CommitSignal;
        commit(
            &mut visitor.socket,
            &mut provider.socket,
            expires_at,
            negotiation.select_path,
            (negotiation.replay_traffic, provider.audit, provider.replay),
            lease.renew(expires_at)?,
        )
        .await?;
        negotiation.committed = true;
        negotiation.probe = None;
        if let Some((attempts, id)) = negotiation.attempt.take() {
            attempts.negotiation_finished(id, false);
        }
        let Some(_active) = negotiation.metrics.track_p2p(negotiation.generation) else {
            return Ok(());
        };
        let reporting = traffic::Report::new(
            negotiation.owner,
            id,
            &mapping.provider,
            negotiation.report_traffic,
            (&mapping.path, bandwidth),
        );
        let account = if endpoint_visitor {
            Some(state.traffic(negotiation.owner).await)
        } else {
            None
        };
        // 运行概览按账号汇总活跃 UDP 会话，业务活跃数已由直连守卫维护。
        let _active_udp = account
            .as_ref()
            .filter(|_| udp)
            .map(|account| account.track_udp());
        let reporting = if let Some(account) = &account {
            reporting
                .with_endpoint(
                    state,
                    &visitor.device.id,
                    provider_credential,
                    account.clone(),
                    negotiation.metrics,
                )
                .await
        } else {
            reporting
        };
        let active = state.active_links.register(ActiveLinkMetadata {
            owner: negotiation.owner.to_owned(),
            path: mapping.path.clone(),
            kind: match negotiation.transport {
                Kind::Tcp => ActiveLinkKind::XtcpDirect,
                Kind::Udp => ActiveLinkKind::NativeUdp,
            },
            transport: Some(RelayProtocol::Quic),
            peer: Some(
                negotiation
                    .origin
                    .map_or(peer_address, |origin| origin.peer),
            ),
            provider: Some(mapping.provider.clone()),
            visitor: Some(peers[0].device.clone()),
            target: Some(mapping.target.clone()),
            security_rule: negotiation.security_rule.clone(),
            can_limit: provider.link_bandwidth,
            public_route: endpoint_visitor,
            endpoint_id: endpoint_visitor.then(|| visitor.device.id.clone()),
            endpoint_path: endpoint_visitor.then(|| mapping.path.clone()),
        });
        if let Some(active) = &active {
            if endpoint_visitor {
                let _ =
                    active.set_endpoint_route(tunnel_session::EndpointRouteMode::EndpointDirect);
            }
            active.establish();
        }
        tracing::info!(
            access_id = %id, visitor = %peers[0].device, provider = %mapping.provider,
            peer = %negotiation.origin.map_or(peer_address, |origin| origin.peer),
            route = %mapping.label, protocol = negotiation.transport.name(),
            target = %target, "直连已建立"
        );
        traffic::run(
            state,
            &mut visitor.socket,
            &mut provider.socket,
            &peers,
            (limit, expires_at, lease),
            reporting,
            (negotiation.replay_traffic, provider.audit, provider.replay),
            (active, provider.link_bandwidth),
        )
        .await
    }
}
