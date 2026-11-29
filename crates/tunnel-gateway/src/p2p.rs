//! 在认证入口协调 XTCP，服务端不接触直连应用数据

mod fallback;
mod probe;
mod signal;
mod traffic;

use crate::private_access::{VisitRequest, authorize_visit};
use anyhow::{Context, Result, ensure};
use probe::Probes;
use signal::{
    ControlIdentity, SIGNAL_TIMEOUT, announce, authorize_lease, pair, reject, send, validate_trust,
};
use std::{
    collections::HashMap,
    future::pending,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, oneshot},
    time::timeout,
};
use tunnel_pki as pki;
use tunnel_protocol::{
    PrivateKind, Response,
    p2p::{NEGOTIATION_BUDGET, SESSION_SECONDS},
};
use tunnel_session::{State, Traffic};
use tunnel_storage::{Device, Mapping};
use tunnel_transport::Socket;
use uuid::Uuid;

const MAX_ACCESSES: usize = 256;
const RENEW_AFTER: Duration = Duration::from_secs(8);

pub struct P2pIngress {
    endpoint: Option<SocketAddr>,
    probes: Arc<Probes>,
    slots: Semaphore,
    pending: Mutex<HashMap<Uuid, PendingProvider>>,
    attempts: fallback::Attempts,
}

pub(super) struct Peer {
    pub(super) socket: Socket,
    pub(super) device: Device,
    pub(super) certificate: String,
    pub(super) expires: i64,
    pub(super) source: IpAddr,
    pub(super) local_port: u16,
}

struct PendingProvider {
    device: String,
    certificate: String,
    generation: Uuid,
    ready: oneshot::Sender<(Peer, Vec<u8>)>,
}

struct Access<'a> {
    ingress: &'a P2pIngress,
    id: Uuid,
}

struct Negotiation<'a> {
    metrics: &'a Traffic,
    owner: &'a str,
    report_traffic: bool,
    committed: bool,
    attempt: Option<(&'a fallback::Attempts, Uuid)>,
    generation: u64,
}

impl Drop for Negotiation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.metrics.record_p2p_failure();
        }
        if let Some((attempts, id)) = self.attempt {
            attempts.negotiation_finished(id, !self.committed);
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
        Ok((
            Arc::new(Self {
                endpoint,
                probes: Arc::default(),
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

    pub(super) async fn provider(
        &self,
        state: &State,
        access_id: Uuid,
        trust: Vec<u8>,
        peer: Peer,
    ) -> Result<()> {
        validate_trust(&trust)?;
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
                && current.generation == expected.generation,
            "直连申请身份或控制代次不符"
        );
        let expected = pending.remove(&access_id).context("直连申请已消费")?;
        expected
            .ready
            .send((peer, trust))
            .map_err(|_| anyhow::anyhow!("访问者已结束"))
    }

    pub(super) async fn visitor(
        &self,
        state: &State,
        mut visitor: Peer,
        path: &str,
        secret: String,
        trust: Vec<u8>,
        (report_traffic, attempt): (bool, Option<Uuid>),
    ) -> Result<()> {
        let request = VisitRequest::Private {
            kind: PrivateKind::Xtcp,
            secret,
        };
        let guard = state.mapping_gate.read().await;
        let (mapping, owner) = match authorize_visit(
            state,
            &visitor.device,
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
        let (mut access, metrics) = state
            .watch_visitor_route(&owner, path, &visitor.device.id)
            .await;
        let generation = metrics.p2p_path_generation();
        drop(guard);
        let Some(endpoint) = self.endpoint else {
            return reject(&mut visitor.socket, "未启用 XTCP UDP 探测，使用中继").await;
        };
        let attempt = attempt.filter(|id| {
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
        let negotiation = Negotiation {
            metrics: &metrics,
            owner: &owner,
            report_traffic,
            committed: false,
            attempt: attempt.map(|id| (&self.attempts, id)),
            generation,
        };
        let Ok(_permit) = self.slots.try_acquire() else {
            return reject(&mut visitor.socket, "XTCP 直连繁忙，使用中继").await;
        };
        tokio::select! {
            biased;
            _ = access.cancelled() => Ok(()),
            result = self.negotiate(state, visitor, endpoint, mapping, trust, negotiation) => result,
        }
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

    async fn negotiate(
        &self,
        state: &State,
        mut visitor: Peer,
        endpoint: SocketAddr,
        mapping: Mapping,
        visitor_trust: Vec<u8>,
        mut negotiation: Negotiation<'_>,
    ) -> Result<()> {
        validate_trust(&visitor_trust)?;
        let id = Uuid::new_v4();
        let _cleanup = Access { ingress: self, id };
        let (wait, visitor_identity, provider_identity) = {
            let controls = state.controls.lock().await;
            let visitor_control = controls
                .get(&visitor.device.id)
                .filter(|control| control.certificate == visitor.certificate && control.p2p)
                .context("访问者控制连接不支持直连或证书已更新")?;
            let provider = controls
                .get(&mapping.provider)
                .filter(|control| control.p2p)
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
        let mut provider = timeout(NEGOTIATION_BUDGET, async {
            let mut visitor_probe = self.probes.issue(visitor.source);
            send(
                &mut visitor.socket,
                &Response::P2pProbe {
                    endpoint,
                    ticket: visitor_probe.id,
                },
            )
            .await?;
            let (mut provider, provider_trust) = wait.await.context("提供端未接受直连")?;
            let mut provider_probe = self.probes.issue(provider.source);
            send(
                &mut provider.socket,
                &Response::P2pProbe {
                    endpoint,
                    ticket: provider_probe.id,
                },
            )
            .await?;
            let (visitor_addr, provider_addr) =
                tokio::try_join!(&mut visitor_probe.address, &mut provider_probe.address)?;
            // 同一公网地址后的两个 socket 仍须有各自独立的来源端口。
            ensure!(
                visitor_addr != provider_addr && visitor_addr.is_ipv4() == provider_addr.is_ipv4(),
                "探测结果不能形成独立的同族对端"
            );
            tokio::try_join!(
                pair(&mut visitor.socket, id, provider_addr, provider_trust),
                pair(&mut provider.socket, id, visitor_addr, visitor_trust),
            )?;
            Ok::<_, anyhow::Error>(provider)
        })
        .await??;
        let peers = [visitor_identity, provider_identity];
        let limit = visitor
            .expires
            .min(provider.expires)
            .min(pki::now() + SESSION_SECONDS);
        let expires_at = timeout(SIGNAL_TIMEOUT, authorize_lease(state, &peers, limit)).await??;
        announce(
            &mut visitor.socket,
            &mut provider.socket,
            Response::P2pCommitted { expires_at },
        )
        .await?;
        negotiation.committed = true;
        if let Some((attempts, id)) = negotiation.attempt.take() {
            attempts.negotiation_finished(id, false);
        }
        negotiation
            .metrics
            .record_p2p_path(negotiation.generation, false);
        let _active = negotiation.metrics.track_p2p();
        let reporting = traffic::Report::new(
            negotiation.owner,
            id,
            &mapping.provider,
            negotiation.report_traffic,
        );
        tracing::info!(access_id = %id, "XTCP 直连已提交");
        traffic::run(
            state,
            &mut visitor.socket,
            &mut provider.socket,
            &peers,
            limit,
            expires_at,
            reporting,
        )
        .await
    }
}
