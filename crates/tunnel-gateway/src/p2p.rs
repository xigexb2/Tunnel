//! 在认证入口协调 XTCP 和端点 UDP 直连，服务端不接触直连应用数据。

mod candidates;
mod fallback;
mod lease;
mod listener;
mod managed;
mod negotiation;
mod peer;
mod probe;
pub(super) mod replay;
mod signal;
mod traffic;
mod udp;

use crate::private_access::{
    EndpointOrigin, VisitAuthorization, VisitRequest, authorize_visit, grant_deadline,
};
use anyhow::{Context, Result, ensure};
pub(super) use peer::Peer;
use probe::{ProbePairProgress, Probes};
use signal::reject;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, oneshot},
    time::Instant,
};
use tunnel_protocol::{Kind, managed_visitors};
use tunnel_session::{P2pFailedAttempt, P2pFailure, State, Traffic};
use uuid::Uuid;

const MAX_ACCESSES: usize = 256;
static PREWARM_SLOTS: Semaphore = Semaphore::const_new(64);
const RENEW_AFTER: Duration = Duration::from_secs(8);

pub struct P2pIngress {
    endpoint: Option<SocketAddr>,
    shared_listen: Option<SocketAddr>,
    probes: Arc<Probes>,
    candidates: candidates::CandidatePolicy,
    authority: Option<Arc<tunnel_pki::Issuer>>,
    lease_signer: Option<lease::Authority>,
    slots: Semaphore,
    pending: Mutex<HashMap<Uuid, PendingProvider>>,
    attempts: fallback::Attempts,
}

struct PendingProvider {
    device: String,
    certificate: String,
    generation: Uuid,
    ready: oneshot::Sender<Peer>,
}

struct Access<'a> {
    ingress: &'a P2pIngress,
    id: Uuid,
}

struct Negotiation<'a> {
    metrics: &'a Traffic,
    owner: &'a str,
    wire_path: &'a str,
    transport: Kind,
    origin: Option<EndpointOrigin>,
    security_rule: Option<String>,
    report_traffic: bool,
    replay_traffic: bool,
    select_path: bool,
    reuse: bool,
    prewarm: bool,
    committed: bool,
    attempt: Option<(&'a fallback::Attempts, Uuid)>,
    generation: u64,
    phase: P2pFailure,
    started: Instant,
    probe: Option<ProbePairProgress>,
}

pub(super) struct VisitCapabilities {
    pub(super) report_traffic: bool,
    pub(super) replay_traffic: bool,
    pub(super) select_path: bool,
    pub(super) prewarm: bool,
    pub(super) attempt: Option<Uuid>,
}

impl Negotiation<'_> {
    fn record_failure(&mut self, cause: P2pFailure) {
        self.metrics.record_p2p_failure(
            self.generation,
            P2pFailedAttempt {
                stage: cause,
                elapsed_ms: u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX),
                probe: self.probe.as_ref().map(ProbePairProgress::snapshot),
            },
        );
        if let Some((attempts, id)) = self.attempt.take() {
            attempts.negotiation_finished(id, true);
        }
    }
}

impl Drop for Negotiation<'_> {
    fn drop(&mut self) {
        if let Some((attempts, id)) = self.attempt.take() {
            attempts.negotiation_finished(id, false);
        }
    }
}

impl Drop for Access<'_> {
    fn drop(&mut self) {
        self.ingress.pending().remove(&self.id);
    }
}

impl P2pIngress {
    pub fn enabled(&self) -> bool {
        self.endpoint.is_some()
    }

    fn pending(&self) -> MutexGuard<'_, HashMap<Uuid, PendingProvider>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) async fn provider(&self, state: &State, access_id: Uuid, peer: Peer) -> Result<()> {
        ensure!(peer.managed, "提供端不支持网关签发的 XTCP 身份");
        let controls = state.controls.lock().await;
        let current = controls
            .get(&peer.device.id)
            .context("提供端控制会话已结束")?;
        let mut pending = self.pending();
        let expected = pending.get(&access_id).context("直连申请已结束")?;
        ensure!(
            peer.device.id == expected.device
                && expected.certificate == peer.certificate
                && current.certificate == peer.certificate
                && current.generation == expected.generation
                && current.managed,
            "直连申请身份或控制代次不符"
        );
        let expected = pending.remove(&access_id).context("直连申请已消费")?;
        expected
            .ready
            .send(peer)
            .map_err(|_| anyhow::anyhow!("访问者已结束"))
    }

    pub(super) async fn visitor(
        &self,
        (state, hooks): (&State, &crate::ServerHooks),
        mut visitor: Peer,
        path: &str,
        request: VisitRequest,
        capabilities: VisitCapabilities,
    ) -> Result<()> {
        ensure!(
            matches!(
                request.kind,
                managed_visitors::Kind::Xtcp | managed_visitors::Kind::Udp
            ),
            "不支持该访问者直连协议"
        );
        let transport = request.transport();
        let guard = state.mapping_gate.read().await;
        let VisitAuthorization {
            mapping,
            owner,
            grant_expiry,
            managed_life,
            security_rule,
        } = match authorize_visit(
            state,
            (&visitor.device, &visitor.certificate),
            path,
            &request,
            visitor.source,
            visitor.local_port,
        )
        .await?
        {
            Ok(route) => route,
            Err(message) => {
                drop(guard);
                return reject(&mut visitor.socket, message).await;
            }
        };
        if let Some(expires) = grant_expiry {
            visitor.expires = visitor.expires.min(expires);
        }
        let origin = managed_life.endpoint();
        // 普通 UDP 访问者授权仅限中继，直连必须命中本代端点专属授权和 UDP 目标。
        if transport == Kind::Udp
            && (origin.is_none()
                || mapping.kind != "udp"
                || !capabilities.report_traffic
                || !capabilities.select_path)
        {
            drop(guard);
            return reject(&mut visitor.socket, "端点 UDP 直连未获授权或协商能力不完整").await;
        }
        if origin.is_some()
            && (mapping.proxy_protocol.is_some()
                || mapping.target.parse::<SocketAddr>().is_err()
                || !mapping.target_settings().is_empty())
        {
            drop(guard);
            return reject(&mut visitor.socket, "当前目标需要中继协议支持").await;
        }
        if state.route_quota(&owner, &mapping.path).await.is_some() {
            drop(guard);
            return reject(
                &mut visitor.socket,
                "映射启用了硬流量配额，只能通过中继访问",
            )
            .await;
        }
        let (mut access, metrics) = state
            .watch_visitor_route(&owner, &mapping.path, &visitor.device.id)
            .await;
        let generation = metrics.p2p_path_generation();
        drop(guard);
        let Some(endpoint) = self.endpoint else {
            return reject(&mut visitor.socket, "未启用 XTCP UDP 探测，使用中继").await;
        };
        if !visitor.managed || self.authority.is_none() {
            return reject(&mut visitor.socket, "当前 XTCP 路径要求托管双向证书").await;
        }
        if capabilities.prewarm && (origin.is_some() || hooks.per_stream_admission()) {
            return reject(&mut visitor.socket, "当前 XTCP 路由仅接受按连接协商").await;
        }
        let _prewarm_permit = if capabilities.prewarm {
            match PREWARM_SLOTS.try_acquire() {
                Ok(permit) => Some(permit),
                Err(_) => return reject(&mut visitor.socket, "XTCP 预热名额已用尽").await,
            }
        } else {
            None
        };
        let attempt = capabilities.attempt.filter(|id| {
            self.attempts.begin(
                *id,
                fallback::RouteKey {
                    owner: &owner,
                    path,
                    device: &visitor.device.id,
                    certificate: &visitor.certificate,
                },
                access.clone(),
                metrics.clone(),
                generation,
            )
        });
        let mut negotiation = Negotiation {
            metrics: &metrics,
            owner: &owner,
            wire_path: path,
            transport,
            origin,
            security_rule,
            report_traffic: capabilities.report_traffic,
            replay_traffic: capabilities.replay_traffic,
            select_path: capabilities.select_path,
            reuse: origin.is_none()
                && capabilities.replay_traffic
                && visitor.reuse
                && !hooks.per_stream_admission(),
            prewarm: capabilities.prewarm,
            committed: false,
            attempt: attempt.map(|id| (&self.attempts, id)),
            generation,
            phase: P2pFailure::VisitorControl,
            started: Instant::now(),
            probe: None,
        };
        let Ok(_permit) = self.slots.try_acquire() else {
            if access.is_current() {
                negotiation.record_failure(P2pFailure::Capacity);
            }
            return reject(&mut visitor.socket, "XTCP 直连繁忙，使用中继").await;
        };
        let result = tokio::select! {
            biased;
            _ = access.cancelled() => Ok(()),
            _ = grant_deadline(grant_expiry) => Ok(()),
            _ = managed_life.cancelled() => Ok(()),
            result = async {
                if let Err(error) = hooks.admit_user(
                    state, &owner, (&mapping).into(), origin.map_or(visitor.source, |origin| origin.peer).ip(), Some(&visitor.device.id),
                ).await {
                    return reject(&mut visitor.socket, &error.to_string()).await;
                }
                self.negotiate(state, visitor, endpoint, mapping, &mut negotiation).await
            } => result,
        };
        if result.is_err() && !negotiation.committed && access.is_current() {
            negotiation.record_failure(negotiation.phase);
        }
        result
    }

    pub(super) fn relay_ready(
        &self,
        id: Uuid,
        owner: &str,
        path: &str,
        device: &str,
        certificate: &str,
    ) {
        self.attempts.relayed(
            id,
            fallback::RouteKey {
                owner,
                path,
                device,
                certificate,
            },
        );
    }
}
