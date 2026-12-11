//! 兼容客户端业务端口的授权、预留和撤销。
//!
//! 创建时间：2026-12-11T21:04:35+0800
//! 版本：0.0.1
//! 作者：xigexb

use super::NativeIngress;
use futures_util::{StreamExt, stream};
use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::SocketAddr,
    ops::RangeInclusive,
    sync::{Arc, Mutex, PoisonError, Weak},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
};
use tunnel_protocol::Kind;
use tunnel_session::State;
use tunnel_storage::{Database, PortPoolEntry};

/// 兼容服务可使用的端口组和端口区间。共享同一启动配置的租约共用一份策略。
#[derive(Clone)]
pub struct CompatPortPolicy(Arc<PortSelection>);

struct PortSelection {
    groups: BTreeSet<String>,
    ranges: Vec<RangeInclusive<u16>>,
}

impl CompatPortPolicy {
    /// 允许已启用的端口匹配指定端口组或区间，空集合拒绝所有端口。
    pub fn new(groups: BTreeSet<String>, ranges: Vec<RangeInclusive<u16>>) -> Self {
        Self(Arc::new(PortSelection { groups, ranges }))
    }

    /// 按当前端口池登记状态复验授权。
    pub async fn permits(&self, db: &Database, port: u16) -> anyhow::Result<bool> {
        Ok(db
            .port_pool_entry(port)
            .await?
            .is_some_and(|entry| self.matches(&entry)))
    }

    fn matches(&self, entry: &PortPoolEntry) -> bool {
        entry.enabled
            && entry.group_enabled
            && (self.0.groups.contains(&entry.group_id)
                || self
                    .0
                    .ranges
                    .iter()
                    .any(|range| range.contains(&entry.port)))
    }
}

/// 已分配的兼容业务端口，持有租约期间占用端口配额。
pub struct CompatPort<T> {
    socket: T,
    lease: Arc<Lease>,
}

impl<T> CompatPort<T> {
    /// 返回已分配的外部端口。
    pub fn port(&self) -> u16 {
        self.lease.port
    }

    /// 返回分配时核实的隧道账号，服务级租约返回空字符串。
    pub fn owner(&self) -> &str {
        match &self.lease.access {
            PortAccess::Policy(_) => "",
            PortAccess::Provider { owner, .. } => owner,
        }
    }

    /// 借用套接字以保持操作与预留同寿命。
    pub fn socket(&self) -> &T {
        &self.socket
    }

    /// 返回撤销快照和通知。调用方收到撤销后应停止监听并结束关联连接。
    pub fn revoked(&self) -> watch::Receiver<bool> {
        self.lease.revoked.subscribe()
    }
}

/// 分配失败时区分授权、协议占用和运行错误。
#[derive(Debug)]
pub enum CompatPortError {
    Disabled,
    ProviderDenied,
    OutsideRange,
    PoolDenied,
    PolicyDenied,
    Occupied,
    Exhausted,
    ProviderLimit,
    ServiceLimit,
    Limit,
    Storage(anyhow::Error),
    Bind(io::Error),
}

impl std::fmt::Display for CompatPortError {
    /// 输出适合直接返回给客户端的失败原因，内部错误由来源保留。
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => output.write_str("兼容业务入口已停用"),
            Self::ProviderDenied => output.write_str("提供端无权接入"),
            Self::OutsideRange => output.write_str("端口不在允许的绑定范围内"),
            Self::PoolDenied => output.write_str("端口未登记或当前提供端无权使用"),
            Self::PolicyDenied => output.write_str("端口未登记、已停用或超出允许范围"),
            Self::Occupied => output.write_str("同协议业务端口已分配"),
            Self::Exhausted => output.write_str("端口池没有可用端口"),
            Self::ProviderLimit => output.write_str("提供端业务监听数量已达上限"),
            Self::ServiceLimit => output.write_str("兼容业务监听数量已达上限"),
            Self::Limit => output.write_str("业务监听数量已达上限"),
            Self::Storage(_) => output.write_str("无法检查端口池授权"),
            Self::Bind(_) => output.write_str("无法绑定业务套接字"),
        }
    }
}

impl std::error::Error for CompatPortError {
    /// 返回套接字或存储操作的内部错误。
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(error) => Some(error.as_ref()),
            Self::Bind(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct CompatPorts(Mutex<HashMap<(u16, &'static str), Weak<Lease>>>);

struct Lease {
    port: u16,
    kind: Kind,
    access: PortAccess<Box<str>>,
    revoked: watch::Sender<bool>,
}

enum PortAccess<T> {
    Policy(CompatPortPolicy),
    Provider { owner: T, id: T },
}

impl<T: AsRef<str>> PortAccess<T> {
    async fn permits(&self, db: &Database, port: u16) -> anyhow::Result<bool> {
        match self {
            Self::Policy(policy) => policy.permits(db, port).await,
            Self::Provider { owner, id } => {
                db.provider_port_permitted(owner.as_ref(), id.as_ref(), port)
                    .await
            }
        }
    }

    async fn candidates(&self, db: &Database, kind: Kind) -> anyhow::Result<Vec<u16>> {
        Ok(match self {
            Self::Policy(policy) => db
                .port_pool_entries()
                .await?
                .into_iter()
                .filter(|entry| policy.matches(entry) && !allocated(entry, kind))
                .map(|entry| entry.port)
                .collect(),
            Self::Provider { owner, id } => db
                .available_ports(owner.as_ref(), id.as_ref(), kind.name())
                .await?
                .into_iter()
                .map(|entry| entry.port)
                .collect(),
        })
    }

    fn denied(&self) -> CompatPortError {
        match self {
            Self::Policy(_) => CompatPortError::PolicyDenied,
            Self::Provider { .. } => CompatPortError::PoolDenied,
        }
    }
}

#[derive(Default)]
pub(super) struct CompatCounts {
    pub(super) total: usize,
    pub(super) service: usize,
    pub(super) providers: HashMap<String, usize>,
}

impl CompatPorts {
    /// 分配完成后登记与租约同寿命的弱引用。
    fn register<T>(
        &self,
        port: u16,
        kind: Kind,
        access: &PortAccess<&str>,
        socket: T,
    ) -> CompatPort<T> {
        let access = match access {
            PortAccess::Policy(policy) => PortAccess::Policy(policy.clone()),
            PortAccess::Provider { owner, id } => PortAccess::Provider {
                owner: (*owner).into(),
                id: (*id).into(),
            },
        };
        let lease = Arc::new(Lease {
            port,
            kind,
            access,
            revoked: watch::Sender::new(false),
        });
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // 已结束的租约在下一次注册时回收，避免索引随历史端口增长。
        entries.retain(|_, entry| entry.strong_count() != 0);
        entries.insert((port, kind.name()), Arc::downgrade(&lease));
        CompatPort { socket, lease }
    }

    /// 在短临界区内读取所有当前租约。
    fn leases(&self) -> Vec<Arc<Lease>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .collect()
    }

    /// 聚合端口池中同号 TCP 和 UDP 各自的占用状态。
    pub(super) fn occupation(&self) -> HashMap<u16, (bool, bool)> {
        let mut ports = HashMap::<u16, (bool, bool)>::new();
        for entry in self.leases() {
            let occupied = ports.entry(entry.port).or_default();
            match entry.kind {
                Kind::Tcp => occupied.0 = true,
                Kind::Udp => occupied.1 = true,
            }
        }
        ports
    }

    /// 判断指定协议端口当前是否持有租约。
    fn occupied(&self, port: u16, kind: Kind) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(port, kind.name()))
            .is_some_and(|entry| entry.strong_count() != 0)
    }

    /// 统计占用的总量、服务级配额和各提供端配额。
    pub(super) fn counts(&self) -> CompatCounts {
        let mut counts = CompatCounts::default();
        for lease in self.leases() {
            counts.total += 1;
            match &lease.access {
                PortAccess::Policy(_) => counts.service += 1,
                PortAccess::Provider { id, .. } => {
                    *counts.providers.entry(id.to_string()).or_default() += 1;
                }
            }
        }
        counts
    }
}

impl NativeIngress {
    /// 在注册提供端的授权范围中独占 TCP 端口，端口 0 从可用资源自动选择。
    pub async fn reserve_compat_tcp(
        &self,
        state: &State,
        owner: &str,
        provider: &str,
        requested: u16,
    ) -> Result<CompatPort<TcpListener>, CompatPortError> {
        self.reserve_compat(
            state,
            PortAccess::Provider {
                owner,
                id: provider,
            },
            requested,
            Kind::Tcp,
            tunnel_transport::reserve_tcp_listener,
        )
        .await
    }

    /// 在注册提供端的授权范围中独占 UDP 端口，端口 0 从可用资源自动选择。
    pub async fn reserve_compat_udp(
        &self,
        state: &State,
        owner: &str,
        provider: &str,
        requested: u16,
    ) -> Result<CompatPort<UdpSocket>, CompatPortError> {
        self.reserve_compat(
            state,
            PortAccess::Provider {
                owner,
                id: provider,
            },
            requested,
            Kind::Udp,
            tunnel_transport::bind_udp_listener,
        )
        .await
    }

    /// 在服务端允许的端口中独占 TCP 端口，端口 0 从可用资源自动选择。
    ///
    /// # Errors
    ///
    /// 入口未启用、端口受限或占用、容量用尽或底层操作失败时返回错误。
    ///
    /// # Cancel safety
    ///
    /// 调用取消或丢弃返回的租约时释放本次预留。
    pub async fn reserve_compat_tcp_with_policy(
        &self,
        state: &State,
        policy: &CompatPortPolicy,
        requested: u16,
    ) -> Result<CompatPort<TcpListener>, CompatPortError> {
        self.reserve_compat(
            state,
            PortAccess::Policy(policy.clone()),
            requested,
            Kind::Tcp,
            tunnel_transport::reserve_tcp_listener,
        )
        .await
    }

    /// 在服务端允许的端口中独占 UDP 端口，端口 0 从可用资源自动选择。
    ///
    /// 错误和取消语义与 [TCP 端口预留](Self::reserve_compat_tcp_with_policy) 相同。
    pub async fn reserve_compat_udp_with_policy(
        &self,
        state: &State,
        policy: &CompatPortPolicy,
        requested: u16,
    ) -> Result<CompatPort<UdpSocket>, CompatPortError> {
        self.reserve_compat(
            state,
            PortAccess::Policy(policy.clone()),
            requested,
            Kind::Udp,
            tunnel_transport::bind_udp_listener,
        )
        .await
    }

    /// 为调用方已绑定的专用 TCP 入口分配业务租约。
    ///
    /// 调用方核实该地址属于唯一可复用的专用监听，并在租约存续期间保持监听。
    ///
    /// # Errors
    ///
    /// 地址不属于已预留的专用端口、端口池未授权、端口已分配或容量用尽时返回错误。
    pub async fn reserve_shared_compat_tcp(
        &self,
        state: &State,
        policy: &CompatPortPolicy,
        address: SocketAddr,
    ) -> Result<CompatPort<()>, CompatPortError> {
        let config = self.config().ok_or(CompatPortError::Disabled)?;
        let port = address.port();
        if port == 0 || address != SocketAddr::new(config.ip, port) || config.allows_port(port) {
            return Err(CompatPortError::OutsideRange);
        }
        let _gate = state.mapping_gate.write().await;
        self.check_compat_capacity(None).await?;
        let access = PortAccess::Policy(policy.clone());
        self.reserve_exact_compat(state, &access, address, Kind::Tcp, |_| Ok(()))
            .await
    }

    /// 返回仍持有租约的兼容协议端口，以 TCP 和 UDP 两个标志表示。
    pub fn compat_port_occupation(&self) -> HashMap<u16, (bool, bool)> {
        self.compat_ports.occupation()
    }

    /// 检查兼容入口是否仍持有指定端口和协议的租约。
    pub fn compat_port_occupied(&self, port: u16, kind: Kind) -> bool {
        self.compat_ports.occupied(port, kind)
    }

    /// 复验资源授权，绑定成功后登记租约。
    async fn reserve_compat<T>(
        &self,
        state: &State,
        access: PortAccess<&str>,
        requested: u16,
        kind: Kind,
        bind: fn(SocketAddr) -> io::Result<T>,
    ) -> Result<CompatPort<T>, CompatPortError> {
        let config = self.config().ok_or(CompatPortError::Disabled)?;
        // 与原生及 Web 映射的授权、持久化和绑定使用同一写锁。
        let _gate = state.mapping_gate.write().await;
        if requested != 0 && !self.allows_port(requested) {
            return Err(CompatPortError::OutsideRange);
        }
        let provider = if let PortAccess::Provider { owner, id } = &access {
            if !state
                .db
                .owns_client(owner, id)
                .await
                .map_err(CompatPortError::Storage)?
                || state
                    .db
                    .device_admission_blocked(id)
                    .await
                    .map_err(CompatPortError::Storage)?
            {
                return Err(CompatPortError::ProviderDenied);
            }
            Some(*id)
        } else {
            None
        };
        self.check_compat_capacity(provider).await?;
        if requested != 0 {
            return self
                .reserve_exact_compat(
                    state,
                    &access,
                    SocketAddr::new(config.ip, requested),
                    kind,
                    bind,
                )
                .await;
        }

        let live = self.compat_port_occupation();
        let candidates = access
            .candidates(&state.db, kind)
            .await
            .map_err(CompatPortError::Storage)?;
        for (index, port) in candidates.into_iter().enumerate() {
            if index % 128 == 127 {
                tokio::task::yield_now().await;
            }
            if !self.allows_port(port)
                || occupied(live.get(&port).copied().unwrap_or_default(), kind)
            {
                continue;
            }
            match bind(SocketAddr::new(config.ip, port)) {
                Ok(socket) => {
                    return Ok(self.compat_ports.register(port, kind, &access, socket));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                    ) => {}
                Err(error) => return Err(CompatPortError::Bind(error)),
            }
        }
        Err(CompatPortError::Exhausted)
    }

    /// 调用方持有映射写锁并且已按入口类型校验监听地址和容量。
    async fn reserve_exact_compat<T>(
        &self,
        state: &State,
        access: &PortAccess<&str>,
        address: SocketAddr,
        kind: Kind,
        bind: fn(SocketAddr) -> io::Result<T>,
    ) -> Result<CompatPort<T>, CompatPortError> {
        let port = address.port();
        let entry = state
            .db
            .port_pool_entry(port)
            .await
            .map_err(CompatPortError::Storage)?
            .ok_or_else(|| access.denied())?;
        let permitted = match access {
            PortAccess::Policy(policy) => policy.matches(&entry),
            PortAccess::Provider { .. } => access
                .permits(&state.db, port)
                .await
                .map_err(CompatPortError::Storage)?,
        };
        if !permitted {
            return Err(access.denied());
        }
        if allocated(&entry, kind) || self.compat_port_occupied(port, kind) {
            return Err(CompatPortError::Occupied);
        }
        let socket = bind(address).map_err(CompatPortError::Bind)?;
        Ok(self.compat_ports.register(port, kind, access, socket))
    }

    /// 调用方持有映射写锁，通知所有已失去授权或无法完成授权检查的租约。
    pub(super) async fn reconcile_compat_ports(&self, state: &State) -> anyhow::Result<()> {
        let leases = self
            .compat_ports
            .leases()
            .into_iter()
            .filter(|lease| !*lease.revoked.borrow());
        let mut rechecks = stream::iter(leases)
            .map(|lease| async move {
                let permitted = lease.access.permits(&state.db, lease.port).await;
                (lease, permitted)
            })
            .buffer_unordered(8);
        let mut first_error = None;
        while let Some((lease, permitted)) = rechecks.next().await {
            match permitted {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
            lease.revoked.send_replace(true);
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// 读取占用快照中与协议匹配的标志。
fn occupied((tcp, udp): (bool, bool), kind: Kind) -> bool {
    match kind {
        Kind::Tcp => tcp,
        Kind::Udp => udp,
    }
}

fn allocated(entry: &PortPoolEntry, kind: Kind) -> bool {
    occupied((entry.tcp_allocated, entry.udp_allocated), kind)
}
