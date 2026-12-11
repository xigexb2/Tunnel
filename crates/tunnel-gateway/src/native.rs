//! 原生业务入口负责端口预留、运行快照和监听回收。

use crate::ServerHooks;
use anyhow::Result;
use backends::Backends;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::{Arc, RwLock},
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore, oneshot, watch},
    task::JoinHandle,
};
use tunnel_protocol::Kind;
use tunnel_session::{State, Traffic};
use tunnel_storage::{AccessPolicy, Mapping, NativeBackend, PublicHealthCheck, SecurityProtocol};
use tunnel_transport as wire;

mod backends;
mod compat_ports;
use compat_ports::CompatPorts;
pub use compat_ports::{CompatPort, CompatPortError, CompatPortPolicy};
mod configuration;
mod diagnostics;
pub use diagnostics::NativeMetrics;
mod health;
mod lifecycle;
mod port;
mod receipts;
mod tcp;
mod traffic;
mod udp;
pub(crate) use udp::{HEADER_BUDGET, MAX_CREDIT, RESPONSE_MULTIPLIER};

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
    pending_reserved_ports: RwLock<HashSet<u16>>,
    trusted_proxies: crate::TrustedProxyPeers,
    hooks: ServerHooks,
    listeners: Mutex<HashMap<RouteKey, Running>>,
    compat_ports: CompatPorts,
    tcp_slots: Arc<Semaphore>,
    udp_slots: Arc<Semaphore>,
}

struct Running {
    key: Endpoint,
    route: watch::Sender<Arc<Route>>,
    task: JoinHandle<()>,
    drain: Option<oneshot::Sender<oneshot::Sender<()>>>,
}

#[derive(Clone)]
struct Route {
    state: Arc<State>,
    hooks: ServerHooks,
    owner: Arc<str>,
    mapping: Mapping,
    backends: Arc<Backends>,
    access: Option<Arc<AccessPolicy>>,
    revoked: watch::Receiver<()>,
    admission: watch::Receiver<()>,
    account_traffic: Arc<Traffic>,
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
    backends: Vec<NativeBackend>,
    health_check: Option<PublicHealthCheck>,
}

impl PortChange {
    pub fn has_backends(&self) -> bool {
        !self.backends.is_empty()
    }

    pub fn set_health_check(&mut self, check: Option<PublicHealthCheck>) {
        self.health_check = check;
    }
}

struct Reserved {
    key: Endpoint,
    listener: Listener,
}

enum Listener {
    Tcp(TcpListener),
    Udp(udp::PacketSocket),
}

#[derive(Debug)]
pub enum PortError {
    Disabled,
    OutsideRange,
    PoolDenied,
    Storage(anyhow::Error),
    ProviderLimit,
    ProxyDestination,
    Limit,
    Bind(io::Error),
}

impl NativeIngress {
    pub fn new(config: Option<NativeConfig>) -> Self {
        Self {
            config,
            pending_reserved_ports: RwLock::default(),
            trusted_proxies: Default::default(),
            hooks: ServerHooks::default(),
            listeners: Mutex::default(),
            compat_ports: CompatPorts::default(),
            tcp_slots: Arc::new(Semaphore::new(diagnostics::TCP_SLOTS)),
            udp_slots: Arc::new(Semaphore::new(diagnostics::UDP_SLOTS)),
        }
    }

    pub fn with_trusted_proxies(mut self, peers: crate::TrustedProxyPeers) -> Self {
        self.trusted_proxies = peers;
        self
    }

    pub fn config(&self) -> Option<&NativeConfig> {
        self.config.as_ref()
    }

    pub fn allows_port(&self, port: u16) -> bool {
        self.config().is_some_and(|config| config.allows_port(port))
            && !self
                .pending_reserved_ports
                .read()
                .expect("读取待启用的专用端口")
                .contains(&port)
    }

    /// 持有映射写锁时，保护刚保存的专用端口直到下一代监听器启动。
    pub fn protect_pending_ports(&self, ports: &[u16]) {
        self.pending_reserved_ports
            .write()
            .expect("登记待启用的专用端口")
            .extend(ports);
    }

    /// 为新发布的监听快照安装业务准入链。
    pub fn with_server_hooks(mut self, hooks: ServerHooks) -> Self {
        self.hooks = hooks;
        self
    }

    pub async fn listening(&self, owner: &str, path: &str) -> bool {
        self.listeners
            .lock()
            .await
            .get(&(owner.to_owned(), path.to_owned()))
            .is_some_and(|entry| !entry.task.is_finished())
    }

    pub async fn restore(&self, state: &Arc<State>) -> Result<()> {
        self.reconcile_ports(state).await?;
        state.db.recover_released_mapping_receipts().await?;
        self.recover_group_history(state).await
    }

    /// 调用方持有映射写锁，先撤下失去端口授权的监听，再恢复可用映射。
    pub async fn reconcile_ports(&self, state: &Arc<State>) -> Result<()> {
        let Some(_) = self.config else { return Ok(()) };
        self.reconcile_compat_ports(state).await?;
        let active: Vec<_> = {
            let listeners = self.listeners.lock().await;
            listeners
                .values()
                .map(|entry| entry.route.borrow().clone())
                .collect()
        };
        for route in active {
            let owner = &route.owner;
            let path = &route.mapping.path;
            if !state
                .db
                .native_port_permitted_for(owner, &route.mapping, route.backends.extra())
                .await?
            {
                state.stop_route(owner, path).await;
                self.remove(owner, path.clone()).await;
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
            let (signals, _) = state.watch_route_use(owner, path).await;
            let route = Route {
                access: access.clone(),
                revoked: signals.revoked,
                admission: signals.admission,
                ..(*previous).clone()
            };
            if let Some(entry) = self.listeners.lock().await.get(&key) {
                entry.route.send_replace(Arc::new(route));
            }
        }
    }

    /// 数据库落库后才发布入口。换端口时先发布新入口，再撤旧监听。
    pub async fn publish(
        &self,
        state: &Arc<State>,
        owner: &str,
        mut row: Mapping,
        change: PortChange,
    ) {
        let path = row.path.clone();
        if !row.enabled {
            self.remove(owner, row.path).await;
            receipts::finish(state, owner, &path, None, true).await;
            return;
        }
        // 原生监听只在配置切换时读取版本，数据面复用该运行快照。
        match state.db.mapping_applied_revision(owner, &row.path).await {
            Ok(revision) => row.applied_revision = Some(revision),
            Err(error) => {
                tracing::warn!(%owner, path = %row.path, %error, "无法确认原生监听的生效版本");
                self.remove(owner, row.path).await;
                receipts::finish(state, owner, &path, None, false).await;
                return;
            }
        }
        let revision = row.applied_revision;
        let key = (owner.to_owned(), row.path.clone());
        let (signals, traffic) = state.watch_route_use(owner, &row.path).await;
        let bandwidth = state.route_bandwidth(owner, &row.path).await;
        let route = Arc::new(Route {
            state: state.clone(),
            hooks: self.hooks.clone(),
            owner: Arc::from(owner),
            mapping: row,
            backends: Arc::new(Backends::new(change.backends, change.health_check)),
            access: change.access,
            revoked: signals.revoked,
            admission: signals.admission,
            account_traffic: state.traffic(owner).await,
            traffic,
            bandwidth,
        });
        let mut listeners = self.listeners.lock().await;
        let Some(Reserved {
            key: endpoint,
            listener,
        }) = change.reserved
        else {
            let activated = if let Some(entry) = listeners
                .get(&key)
                .filter(|entry| !entry.task.is_finished())
            {
                entry.route.send_replace(route);
                true
            } else {
                false
            };
            drop(listeners);
            receipts::finish(state, owner, &path, revision, activated).await;
            return;
        };

        let (tx, rx) = watch::channel(route);
        let (task, drain) = match listener {
            Listener::Tcp(listener) => {
                let (drain, requested) = oneshot::channel();
                let task = tokio::spawn(tcp::run(
                    listener,
                    rx,
                    self.tcp_slots.clone(),
                    self.trusted_proxies.clone(),
                    requested,
                ));
                (task, Some(drain))
            }
            Listener::Udp(listener) => (
                tokio::spawn(udp::run(listener, rx, self.udp_slots.clone())),
                None,
            ),
        };
        let previous = listeners.insert(
            key,
            Running {
                key: endpoint,
                route: tx,
                task,
                drain,
            },
        );
        drop(listeners);
        if let Some(previous) = previous {
            previous.stop().await;
        }
        receipts::finish(
            state,
            owner,
            &path,
            revision,
            self.listening(owner, &path).await,
        )
        .await;
    }
}

impl Route {
    async fn admit_user(&self, source: IpAddr) -> Result<()> {
        self.hooks
            .admit_user(
                &self.state,
                &self.owner,
                (&self.mapping).into(),
                source,
                None,
            )
            .await
    }

    fn allows_peer(&self, ip: IpAddr, protocol: SecurityProtocol) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.allows_for(ip, Some(protocol), self.mapping.port))
    }
}
