//! 注册并回收同一 FRP 会话的代理和转发任务。

use super::{
    Service,
    business::serve_udp,
    rate::{RateLimit, wrap_work},
    session::FrpSession,
};
use crate::run::frp_ingress::{FrpReservation, FrpTcpPort};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::{
    net::TcpStream,
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;
use tunnel_frp::NewProxy;
use tunnel_session::frp_proxies::{FrpProxy, FrpProxyLease};

const MAX_TCP_VISITORS: usize = 128;
const MAX_PROXIES_PER_SESSION: usize = 256;

// 名称租约覆盖业务任务的整个生命周期，避免并发注册同名代理。
#[derive(Default)]
pub(super) struct ProxyNames(Arc<Mutex<HashSet<String>>>);

impl ProxyNames {
    fn reserve(&self, name: &str) -> Result<ProxyName> {
        let mut names = self.0.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(names.insert(name.to_owned()), "FRP proxy 名称已存在");
        Ok(ProxyName {
            names: self.0.clone(),
            name: name.to_owned(),
            registration: None,
        })
    }
}

struct ProxyName {
    names: Arc<Mutex<HashSet<String>>>,
    name: String,
    registration: Option<FrpProxyLease>,
}

impl Drop for ProxyName {
    fn drop(&mut self) {
        self.names
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.name);
    }
}

#[derive(Default)]
pub(super) struct ProxySet(HashMap<String, ProxyTask>);

struct ProxyTask {
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl ProxyTask {
    fn cancel(&self) {
        self.stop.cancel();
    }

    async fn join(&mut self) {
        let _ = (&mut self.task).await;
    }
}

impl Drop for ProxyTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ProxySet {
    pub(super) async fn install(
        &mut self,
        service: &Service,
        session: &Arc<FrpSession>,
        proxy: NewProxy,
    ) -> Result<String> {
        ensure!(
            !proxy.proxy_name.is_empty()
                && proxy.proxy_name.len() <= 256
                && !proxy.proxy_name.chars().any(char::is_control),
            "FRP proxy 名称无效"
        );
        self.0.retain(|_, task| !task.task.is_finished());
        ensure!(
            self.0.len() < MAX_PROXIES_PER_SESSION,
            "FRP 会话的代理数量已达上限"
        );
        let stop = session.cancellation().child_token();
        let task_stop = stop.clone();
        let name = proxy.proxy_name.clone();
        let mut name_lease = service.proxy_names.reserve(&name)?;
        let managed_id = session.managed_id();
        let proxy_type = proxy.proxy_type.clone();
        let publish_name = |address: &str| {
            name_lease.registration = managed_id.map(|id| {
                service.ingress.state().frp_proxies.register(
                    id,
                    FrpProxy {
                        name: name.clone(),
                        proxy_type,
                        remote_addr: address.to_owned(),
                    },
                )
            });
            name_lease
        };
        let session = session.clone();
        let (address, task) = match proxy.proxy_type.as_str() {
            "tcp" | "udp" => {
                let reservation = service.ingress.install(&proxy).await?;
                let address = reservation.address();
                let task = tokio::spawn(run_pooled(
                    reservation,
                    session,
                    proxy,
                    publish_name(&address),
                    task_stop,
                    service.visitor_slots.clone(),
                ));
                (address, task)
            }
            "xtcp" => {
                let lease = service.nat.register(&session, proxy, task_stop.clone())?;
                let name_lease = publish_name("");
                let task = tokio::spawn(async move {
                    let _leases = (lease, name_lease);
                    task_stop.cancelled().await;
                });
                (String::new(), task)
            }
            _ => {
                let (address, lease) = service.business.register(session, proxy).await?;
                let name_lease = publish_name(&address);
                let task = tokio::spawn(async move {
                    let _name = name_lease;
                    tokio::select! {
                        _ = task_stop.cancelled() => {}
                        _ = lease.listener_closed() => {}
                    }
                });
                (address, task)
            }
        };
        tracing::info!(
            proxy = ?name,
            remote_addr = ?address,
            "FRP 业务代理已启用"
        );
        self.0.insert(name, ProxyTask { stop, task });
        Ok(address)
    }

    pub(super) async fn close(&mut self, name: &str) {
        if let Some(task) = self.0.get_mut(name) {
            // 等待期间保留任务，控制会话退出时仍能等待端口租约释放。
            task.cancel();
            task.join().await;
            self.0.remove(name);
        }
    }

    pub(super) async fn shutdown(&mut self) {
        let tasks = std::mem::take(&mut self.0);
        for task in tasks.values() {
            task.cancel();
        }
        for mut task in tasks.into_values() {
            task.join().await;
        }
    }
}

async fn run_pooled(
    reservation: FrpReservation,
    session: Arc<FrpSession>,
    proxy: NewProxy,
    _name: ProxyName,
    stop: CancellationToken,
    visitor_slots: Arc<Semaphore>,
) {
    let name = proxy.proxy_name.clone();
    let rate = RateLimit::from_proxy(&proxy);
    let result = match reservation {
        FrpReservation::Tcp(lease) => {
            let mut revoked = lease.revoked();
            let closed = async {
                tokio::select! {
                    _ = revoked.wait_for(|revoked| *revoked) => {}
                    _ = stop.cancelled() => {}
                }
            };
            serve_tcp(&lease, session, &proxy, rate, visitor_slots, closed).await
        }
        FrpReservation::Udp(lease) => {
            let mut revoked = lease.revoked();
            tokio::select! {
                biased;
                _ = revoked.wait_for(|revoked| *revoked) => Ok(()),
                _ = stop.cancelled() => Ok(()),
                result = serve_udp(lease.socket(), session.clone(), proxy, rate) => result,
            }
        }
    };
    if let Err(error) = result {
        tracing::warn!(proxy = ?name, %error, "FRP 业务代理结束");
    }
}

async fn serve_tcp(
    listener: &FrpTcpPort,
    session: Arc<FrpSession>,
    proxy: &NewProxy,
    rate: Option<RateLimit>,
    visitor_slots: Arc<Semaphore>,
    closed: impl Future<Output = ()>,
) -> Result<()> {
    tokio::pin!(closed);
    let proxy = Arc::new(proxy.clone());
    let mut visitors = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = &mut closed => break Ok(()),
            Some(result) = visitors.join_next() => {
                if let Err(error) = result {
                    tracing::debug!(%error, "FRP TCP 转发任务结束");
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted.context("接受 FRP TCP 业务连接") {
                    Ok(pair) => pair,
                    Err(error) => break Err(error),
                };
                if visitors.len() >= MAX_TCP_VISITORS {
                    continue;
                }
                let Ok(permit) = visitor_slots.clone().try_acquire_owned() else {
                    continue;
                };
                let proxy = proxy.clone();
                let session = session.clone();
                let rate = rate.clone();
                visitors.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = forward_tcp(stream, peer, &session, &proxy, rate.as_ref()).await {
                        tracing::debug!(proxy = ?proxy.proxy_name, %peer, %error, "FRP TCP 转发结束");
                    }
                });
            }
        }
    };
    visitors.shutdown().await;
    result
}

async fn forward_tcp(
    mut visitor: TcpStream,
    peer: SocketAddr,
    session: &FrpSession,
    proxy: &NewProxy,
    rate: Option<&RateLimit>,
) -> Result<()> {
    let (work, _) = session
        .start_work(&proxy.proxy_name, Some(peer), Some(visitor.local_addr()?))
        .await?;
    let mut work = wrap_work(work, session.token().as_bytes(), proxy, rate)?;
    tokio::io::copy_bidirectional(&mut visitor, &mut work).await?;
    Ok(())
}
