//! 原生业务入口负责端口预留、运行快照和监听回收。

use crate::{
    relay::{FlowMetrics, lifetime},
    request_work_with_proxy,
};
use anyhow::Result;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, Semaphore, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tunnel_protocol::Kind;
use tunnel_session::{State, Traffic};
use tunnel_storage::{AccessPolicy, Mapping, SecurityProtocol};
use tunnel_transport as wire;

mod udp;

const LISTENER_LIMIT: usize = 512;

#[derive(Clone)]
pub struct NativeConfig {
    pub ip: IpAddr,
    pub ports: Vec<RangeInclusive<u16>>,
    pub max_ports_per_provider: usize,
}

impl NativeConfig {
    pub fn allows_port(&self, port: u16) -> bool {
        self.ports.iter().any(|range| range.contains(&port))
    }
}

type RouteKey = (String, String);

pub struct NativeIngress {
    config: Option<NativeConfig>,
    listeners: Mutex<HashMap<RouteKey, Running>>,
    tcp_slots: Arc<Semaphore>,
    udp_slots: Arc<Semaphore>,
}

struct Running {
    key: Endpoint,
    route: watch::Sender<Arc<Route>>,
    task: JoinHandle<()>,
}

#[derive(Clone)]
struct Route {
    state: Arc<State>,
    mapping: Mapping,
    access: Option<Arc<AccessPolicy>>,
    revoked: watch::Receiver<()>,
    account_traffic: Arc<Traffic>,
    device_traffic: Arc<Traffic>,
    traffic: Arc<Traffic>,
    bandwidth: Arc<wire::bandwidth::BandwidthLimiter>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Endpoint {
    addr: SocketAddr,
    kind: Kind,
}

pub struct PortChange {
    reserved: Option<Reserved>,
    access: Option<Arc<AccessPolicy>>,
}

struct Reserved {
    key: Endpoint,
    listener: Listener,
}

enum Listener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

#[derive(Debug)]
pub enum PortError {
    Disabled,
    OutsideRange,
    PoolDenied,
    Storage(anyhow::Error),
    ProviderLimit,
    Limit,
    Bind(io::Error),
}

impl NativeIngress {
    pub fn new(config: Option<NativeConfig>) -> Self {
        Self {
            config,
            listeners: Mutex::default(),
            tcp_slots: Arc::new(Semaphore::new(1024)),
            udp_slots: Arc::new(Semaphore::new(256)),
        }
    }

    pub fn config(&self) -> Option<&NativeConfig> {
        self.config.as_ref()
    }

    pub async fn listening(&self, owner: &str, path: &str) -> bool {
        self.listeners
            .lock()
            .await
            .get(&(owner.to_owned(), path.to_owned()))
            .is_some_and(|entry| !entry.task.is_finished())
    }

    pub async fn restore(&self, state: &Arc<State>) -> Result<()> {
        self.reconcile_ports(state).await
    }

    /// 调用方持有映射写锁，先撤下失去端口授权的监听，再恢复可用映射。
    pub async fn reconcile_ports(&self, state: &Arc<State>) -> Result<()> {
        let Some(_) = self.config else { return Ok(()) };
        let active: Vec<_> = {
            let listeners = self.listeners.lock().await;
            listeners
                .iter()
                .map(|((owner, _), entry)| (owner.clone(), entry.route.borrow().mapping.clone()))
                .collect()
        };
        for (owner, row) in active {
            if !state.db.native_port_permitted(&owner, &row).await? {
                state.stop_route(&owner, &row.path).await;
                self.remove(&owner, row.path).await;
            }
        }
        let mut offset = 0;
        loop {
            let batch = state.db.enabled_native_mappings(offset).await?;
            if batch.is_empty() {
                return Ok(());
            }
            offset += batch.len() as i64;
            for (row, owner) in batch {
                if self.listening(&owner, &row.path).await {
                    continue;
                }
                match self.prepare_managed(state, &owner, &row).await {
                    Ok(change) => self.publish(state, &owner, row, change).await,
                    Err(PortError::PoolDenied) => {}
                    Err(error) => {
                        tracing::warn!(%owner, path = %row.path, ?error, "原生入口恢复失败")
                    }
                }
            }
        }
    }

    pub async fn prepare_managed(
        &self,
        state: &State,
        owner: &str,
        row: &Mapping,
    ) -> Result<PortChange, PortError> {
        let mut change = PortChange {
            reserved: None,
            access: None,
        };
        if row.port.is_some() && row.enabled {
            if !state
                .db
                .native_port_permitted(owner, row)
                .await
                .map_err(PortError::Storage)?
            {
                return Err(PortError::PoolDenied);
            }
            change.access = state
                .db
                .route_access(owner, &row.path)
                .await
                .map_err(PortError::Storage)?
                .map(Arc::new);
            change.reserved = self.prepare(owner, row).await?;
        }
        Ok(change)
    }

    /// 在映射写锁内撤销旧代次，再为已运行的入口发布编译后的规则。
    pub async fn refresh_access(
        &self,
        state: &State,
        owner: &str,
        paths: &[String],
        access: Option<AccessPolicy>,
    ) {
        let access = access.map(Arc::new);
        state
            .stop_routes(owner, paths.iter().map(String::as_str))
            .await;
        for path in paths {
            let key = (owner.to_owned(), path.clone());
            let previous = self
                .listeners
                .lock()
                .await
                .get(&key)
                .map(|entry| Arc::clone(&entry.route.borrow()));
            let Some(previous) = previous else { continue };
            let (revoked, _) = state.watch_route(owner, path).await;
            let route = Route {
                access: access.clone(),
                revoked,
                ..(*previous).clone()
            };
            if let Some(entry) = self.listeners.lock().await.get(&key) {
                entry.route.send_replace(Arc::new(route));
            }
        }
    }

    /// 调用方串行处理映射更新。只预留套接字，提交前不启动转发任务。
    async fn prepare(&self, owner: &str, row: &Mapping) -> Result<Option<Reserved>, PortError> {
        let Some(port) = row.port else {
            return Ok(None);
        };
        if !row.enabled {
            return Ok(None);
        }
        let config = self.config.as_ref().ok_or(PortError::Disabled)?;
        if !config.allows_port(port) {
            return Err(PortError::OutsideRange);
        }
        let key = Endpoint {
            addr: SocketAddr::new(config.ip, port),
            kind: if row.kind == "tcp" {
                Kind::Tcp
            } else {
                Kind::Udp
            },
        };
        let listeners = self.listeners.lock().await;
        let route_key = (owner.to_owned(), row.path.clone());
        let previous = listeners
            .get(&route_key)
            .filter(|entry| !entry.task.is_finished());
        if config.max_ports_per_provider > 0 {
            let other_ports = listeners
                .iter()
                .filter(|(id, entry)| {
                    *id != &route_key
                        && !entry.task.is_finished()
                        && entry.route.borrow().mapping.provider == row.provider
                })
                .count();
            if other_ports >= config.max_ports_per_provider {
                return Err(PortError::ProviderLimit);
            }
        }
        if previous.is_some_and(|entry| entry.key == key) {
            return Ok(None);
        }
        if previous.is_none()
            && listeners
                .values()
                .filter(|entry| !entry.task.is_finished())
                .count()
                >= LISTENER_LIMIT
        {
            return Err(PortError::Limit);
        }
        drop(listeners);
        let listener = match key.kind {
            Kind::Tcp => TcpListener::bind(key.addr).await.map(Listener::Tcp),
            Kind::Udp => UdpSocket::bind(key.addr).await.map(Listener::Udp),
        }
        .map_err(PortError::Bind)?;
        Ok(Some(Reserved { key, listener }))
    }

    /// 数据库落库后才发布入口。换端口时先发布新入口，再撤旧监听。
    pub async fn publish(&self, state: &Arc<State>, owner: &str, row: Mapping, change: PortChange) {
        if !row.enabled {
            self.remove(owner, row.path).await;
            return;
        }
        let key = (owner.to_owned(), row.path.clone());
        let (revoked, traffic) = state.watch_route(owner, &row.path).await;
        let bandwidth = state.route_bandwidth(owner, &row.path).await;
        let device_traffic = state.history.device_traffic(owner, &row.provider).await;
        let route = Arc::new(Route {
            state: state.clone(),
            mapping: row,
            access: change.access,
            revoked,
            account_traffic: state.traffic(owner).await,
            device_traffic,
            traffic,
            bandwidth,
        });
        let mut listeners = self.listeners.lock().await;
        let Some(Reserved {
            key: endpoint,
            listener,
        }) = change.reserved
        else {
            if let Some(entry) = listeners.get(&key) {
                entry.route.send_replace(route);
            }
            return;
        };

        let (tx, rx) = watch::channel(route);
        let task = match listener {
            Listener::Tcp(listener) => tokio::spawn(run_tcp(listener, rx, self.tcp_slots.clone())),
            Listener::Udp(listener) => tokio::spawn(udp::run(listener, rx, self.udp_slots.clone())),
        };
        let previous = listeners.insert(
            key,
            Running {
                key: endpoint,
                route: tx,
                task,
            },
        );
        drop(listeners);
        if let Some(previous) = previous {
            previous.stop().await;
        }
    }

    pub async fn remove(&self, owner: &str, path: String) {
        let previous = self
            .listeners
            .lock()
            .await
            .remove(&(owner.to_owned(), path));
        if let Some(previous) = previous {
            previous.stop().await;
        }
    }
}

impl Running {
    async fn stop(self) {
        drop(self.route);
        if let Err(error) = self.task.await {
            tracing::error!(%error, "原生监听任务异常退出");
        }
    }
}

impl Route {
    fn allows_peer(&self, ip: IpAddr, protocol: SecurityProtocol) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.allows_for(ip, Some(protocol), self.mapping.port))
    }

    fn metrics(&self) -> FlowMetrics<'_> {
        FlowMetrics::new(&self.account_traffic, &self.traffic, &self.device_traffic)
    }
}

async fn run_tcp(
    listener: TcpListener,
    mut route: watch::Receiver<Arc<Route>>,
    slots: Arc<Semaphore>,
) {
    loop {
        tokio::select! {
            biased;
            changed = route.changed() => if changed.is_err() { return; },
            accepted = listener.accept() => match accepted {
                Ok((tcp, peer)) => {
                    let current = route.borrow().clone();
                    if !current.allows_peer(peer.ip(), SecurityProtocol::Tcp) { continue; }
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) = forward_tcp(tcp, current).await {
                            tracing::debug!(%error, "原生 TCP 转发已结束");
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "原生 TCP 接入失败");
                    tokio::select! {
                        _ = sleep(Duration::from_millis(100)) => {},
                        changed = route.changed() => if changed.is_err() { return; },
                    }
                }
            },
        }
    }
}

async fn forward_tcp(tcp: TcpStream, route: Arc<Route>) -> Result<()> {
    let mut revoked = route.revoked.clone();
    tokio::select! {
        biased;
        _ = revoked.changed() => Ok(()),
        result = async {
            wire::tune_tcp(&tcp);
            // 只使用已通过安全组检查的接入套接字地址。
            let addresses = if route.mapping.proxy_protocol.is_some() {
                Some((tcp.peer_addr()?, tcp.local_addr()?))
            } else {
                None
            };
            let (bound, _) =
                request_work_with_proxy(&route.state, &route.mapping, Kind::Tcp, false, false, addresses)
                    .await.inspect_err(|_| route.traffic.record_failed_attempt())?;
            let metrics = route.metrics();
            let _active = metrics.route.track_session();
            tokio::select! {
                biased;
                _ = bound.device_use.cancelled() => Ok(()),
                result = timeout(
                    lifetime(bound.expires),
                    wire::tcp_bridge_limited(bound.socket, tcp, &route.bandwidth,
                        |len| metrics.record(len, false, true),
                        |len| metrics.record(len, false, false),
                    ),
                ) => result?,
            }
        } => result,
    }
}
