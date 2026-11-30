//! 跟踪直连协商阶段，并在双方就绪后提交数据路径

use super::probe::ProbePairProgress;
use super::signal::{
    ControlIdentity, SIGNAL_TIMEOUT, authorize_lease, commit, pair, validate_trust,
};
use super::{Access, Negotiation, P2pIngress, Peer, PendingProvider, candidates, managed, traffic};
use anyhow::{Context, Result, ensure};
use std::net::SocketAddr;
use tokio::{sync::oneshot, time::timeout};
use tunnel_pki as pki;
use tunnel_protocol::{
    Response,
    p2p::{NEGOTIATION_BUDGET, SESSION_SECONDS},
};
use tunnel_session::{P2pFailure, State};
use tunnel_storage::Mapping;
use uuid::Uuid;

impl P2pIngress {
    pub(super) async fn negotiate(
        &self,
        state: &State,
        mut visitor: Peer,
        endpoint: SocketAddr,
        mapping: Mapping,
        visitor_trust: Vec<u8>,
        negotiation: &mut Negotiation<'_>,
    ) -> Result<()> {
        validate_trust(&visitor_trust)?;
        let id = Uuid::new_v4();
        let _cleanup = Access { ingress: self, id };
        negotiation.phase = P2pFailure::ProviderControl;
        let confirmed = crate::control::mapping_assignments::ready(state, &mapping).await?;
        let (wait, visitor_identity, provider_identity) = {
            let controls = state.controls.lock().await;
            let visitor_control = controls
                .get(&visitor.device.id)
                .filter(|control| {
                    control.certificate == visitor.certificate && control.p2p && control.managed
                })
                .context("访问者控制连接不支持直连或证书已更新")?;
            negotiation.phase = P2pFailure::ProviderControl;
            let provider = controls
                .get(&mapping.provider)
                .filter(|control| {
                    control.p2p && crate::control::mapping_assignments::current(control, confirmed)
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
            provider
                .commands
                .try_send(Response::OpenP2p {
                    access_id: id,
                    target: mapping.target.parse()?,
                })
                .context("提供端控制队列繁忙")?;
            (wait, visitor_identity, provider_identity)
        };
        let (mut provider, bandwidth) = timeout(NEGOTIATION_BUDGET, async {
            negotiation.phase = P2pFailure::ProbeSignal;
            let mut visitor_probe = self.probes.issue(visitor.source);
            candidates::request(&mut visitor, endpoint, visitor_probe.id).await?;
            negotiation.phase = P2pFailure::ProviderControl;
            let (mut provider, provider_trust) = wait.await.context("提供端未接受直连")?;
            negotiation.phase = P2pFailure::ProbeSignal;
            let mut provider_probe = self.probes.issue(provider.source);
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
            if let Some(authority) = self
                .authority
                .as_ref()
                .filter(|_| visitor.managed && provider.managed)
            {
                let limit = visitor
                    .expires
                    .min(provider.expires)
                    .min(pki::now() + SESSION_SECONDS);
                let peers = [visitor_identity.clone(), provider_identity.clone()];
                authorize_lease(state, &peers, limit).await?;
                let reuse = negotiation.reuse && provider.reuse && provider.audit;
                managed::pair(
                    authority,
                    [&mut visitor, &mut provider],
                    id,
                    [
                        (visitor_addr, visitor_report.unwrap_or_default()),
                        (provider_addr, provider_report.unwrap_or_default()),
                    ],
                    (limit, reuse),
                    policy,
                )
                .await?;
            } else {
                ensure!(policy.is_none(), "提供端或访问端未协商直连限速，改用中继");
                tokio::try_join!(
                    pair(
                        &mut visitor.socket,
                        id,
                        provider_addr,
                        provider_report,
                        provider_trust
                    ),
                    pair(
                        &mut provider.socket,
                        id,
                        visitor_addr,
                        visitor_report,
                        visitor_trust
                    ),
                )?;
            }
            Ok::<_, anyhow::Error>((provider, bandwidth))
        })
        .await??;
        let peers = [visitor_identity, provider_identity];
        let limit = visitor
            .expires
            .min(provider.expires)
            .min(pki::now() + SESSION_SECONDS);
        negotiation.phase = P2pFailure::LeaseAuthorization;
        let expires_at = timeout(SIGNAL_TIMEOUT, authorize_lease(state, &peers, limit)).await??;
        negotiation.phase = P2pFailure::CommitSignal;
        commit(
            &mut visitor.socket,
            &mut provider.socket,
            expires_at,
            negotiation.select_path,
            (negotiation.replay_traffic, provider.audit),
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
        tracing::info!(access_id = %id, "XTCP 直连已提交");
        traffic::run(
            state,
            &mut visitor.socket,
            &mut provider.socket,
            &peers,
            (limit, expires_at),
            reporting,
            (negotiation.replay_traffic, provider.audit),
        )
        .await
    }
}
