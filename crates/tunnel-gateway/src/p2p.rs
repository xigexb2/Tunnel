//! 在认证入口协调 XTCP，服务端不接触直连应用数据

mod candidates;
mod fallback;
mod lease;
mod managed;
mod negotiation;
mod peer;
mod probe;
pub(super) mod replay;
mod signal;
mod traffic;

use crate::private_access::{VisitAuthorization, VisitRequest, authorize_visit, grant_deadline};
use anyhow::{Context, Result, ensure};
pub(super) use peer::Peer;
use probe::{ProbePairProgress, Probes};
use signal::reject;
use std::{
    collections::HashMap,
    future::pending,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, oneshot},
    time::Instant,
};
use tunnel_session::{P2pFailedAttempt, P2pFailure, State, Traffic};
use uuid::Uuid;

const MAX_ACCESSES: usize = 256;
static PREWARM_SLOTS: Semaphore = Semaphore::const_new(64);
const RENEW_AFTER: Duration = Duration::from_secs(8);

pub struct P2pIngress {
    endpoint: Option<SocketAddr>,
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

    pub async fn bind(
        listen: Option<SocketAddr>,
        advertise: Option<SocketAddr>,
    ) -> Result<(Arc<Self>, Option<UdpSocket>)> {
        Self::bind_with_authority(listen, advertise, None).await
    }

    /// 直连叶证书使用当前部署的签发 CA。
    pub async fn bind_managed(
        listen: Option<SocketAddr>,
        advertise: Option<SocketAddr>,
        issuer: Arc<tunnel_pki::Issuer>,
    ) -> Result<(Arc<Self>, Option<UdpSocket>)> {
        Self::bind_with_authority(listen, advertise, listen.is_some().then_some(issuer)).await
    }

    async fn bind_with_authority(
        listen: Option<SocketAddr>,
        advertise: Option<SocketAddr>,
        authority: Option<Arc<tunnel_pki::Issuer>>,
    ) -> Result<(Arc<Self>, Option<UdpSocket>)> {
        ensure!(
            listen.is_some() || advertise.is_none(),
            "公布探测地址需要先启用探测监听"
        );
        let socket = match listen {
            Some(listen) => Some(
                UdpSocket::bind(listen)
                    .await
                    .context("绑定 XTCP 探测入口")?,
            ),
            None => None,
        };
        let endpoint = socket
            .as_ref()
            .map(|socket| socket.local_addr())
            .transpose()?;
        if let (Some(local), Some(public)) = (endpoint, advertise) {
            ensure!(
                local.is_ipv4() == public.is_ipv4(),
                "探测地址的 IP 族必须与监听一致"
            );
        }
        let endpoint = advertise.or(endpoint);
        if let Some(endpoint) = endpoint {
            ensure!(
                !endpoint.ip().is_unspecified()
                    && !endpoint.ip().is_multicast()
                    && endpoint.port() != 0,
                "XTCP 需公布可访问的 UDP 地址和非零端口"
            );
            tracing::info!(address = %endpoint, "XTCP 探测入口已启动");
        }
        let candidates = if endpoint.is_some() {
            candidates::CandidatePolicy::load().await?
        } else {
            candidates::CandidatePolicy::default()
        };
        Ok((
            Arc::new(Self {
                endpoint,
                probes: Arc::default(),
                candidates,
                authority,
                lease_signer: endpoint.map(|_| lease::Authority::new()).transpose()?,
                slots: Semaphore::new(MAX_ACCESSES),
                pending: Mutex::default(),
                attempts: fallback::Attempts::default(),
            }),
            socket,
        ))
    }

    pub async fn run(&self, socket: Option<UdpSocket>) -> Result<()> {
        if let Some(socket) = socket {
            self.probes.serve(socket).await?;
        }
        pending().await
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
            peer.device.role == "provider"
                && peer.device.id == expected.device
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
        grant: Uuid,
        capabilities: VisitCapabilities,
    ) -> Result<()> {
        let request = VisitRequest {
            kind: tunnel_protocol::managed_visitors::Kind::Xtcp,
            grant,
        };
        let guard = state.mapping_gate.read().await;
        let VisitAuthorization {
            mapping,
            owner,
            grant_expiry,
            managed_life,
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
            Err(message) => return reject(&mut visitor.socket, message).await,
        };
        if let Some(expires) = grant_expiry {
            visitor.expires = visitor.expires.min(expires);
        }
        if state.route_quota(&owner, path).await.is_some() {
            drop(guard);
            return reject(
                &mut visitor.socket,
                "映射启用了硬流量配额，只能通过中继访问",
            )
            .await;
        }
        let (mut access, metrics) = state
            .watch_visitor_route(&owner, path, &visitor.device.id)
            .await;
        let generation = metrics.p2p_path_generation();
        drop(guard);
        let Some(endpoint) = self.endpoint else {
            return reject(&mut visitor.socket, "未启用 XTCP UDP 探测，使用中继").await;
        };
        if !visitor.managed || self.authority.is_none() {
            return reject(&mut visitor.socket, "当前 XTCP 路径要求托管双向证书").await;
        }
        if capabilities.prewarm && (self.authority.is_none() || hooks.per_stream_admission()) {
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
            report_traffic: capabilities.report_traffic,
            replay_traffic: capabilities.replay_traffic,
            select_path: capabilities.select_path,
            reuse: capabilities.replay_traffic && visitor.reuse && !hooks.per_stream_admission(),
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
                    state, &owner, (&mapping).into(), visitor.source, Some(&visitor.device.id),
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
