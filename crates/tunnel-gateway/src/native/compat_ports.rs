//! 兼容客户端业务端口的授权、预留和撤销。
//!
//! 创建时间：2026-12-11T21:04:35+0800
//! 版本：0.0.1
//! 作者：xigexb

use super::NativeIngress;
use futures_util::{StreamExt, stream};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError, Weak},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
};
use tunnel_protocol::Kind;
use tunnel_session::State;

/// 已绑定的兼容入口。任务退出时释放套接字和端口配额。
pub struct CompatPort<T> {
    socket: T,
    lease: Arc<Lease>,
}

impl<T> CompatPort<T> {
    /// 返回已经分配并绑定的外部端口。
    pub fn port(&self) -> u16 {
        self.lease.port
    }

    /// 返回在分配时核实的隧道账号。
    pub fn owner(&self) -> &str {
        &self.lease.owner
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
    Occupied,
    Exhausted,
    ProviderLimit,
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
            Self::Occupied => output.write_str("同协议业务端口已分配"),
            Self::Exhausted => output.write_str("端口池没有可用端口"),
            Self::ProviderLimit => output.write_str("提供端业务监听数量已达上限"),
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
    owner: Box<str>,
    provider: Box<str>,
    revoked: watch::Sender<bool>,
}

impl CompatPorts {
    /// 在绑定成功后登记与套接字同寿命的弱引用。
    fn register<T>(
        &self,
        port: u16,
        kind: Kind,
        owner: &str,
        provider: &str,
        socket: T,
    ) -> CompatPort<T> {
        let lease = Arc::new(Lease {
            port,
            kind,
            owner: owner.into(),
            provider: provider.into(),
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

    /// 统计已占用的全局配额和各提供端配额。
    pub(super) fn provider_counts(&self) -> (usize, HashMap<String, usize>) {
        let leases = self.leases();
        let mut counts = HashMap::new();
        for lease in &leases {
            *counts.entry(lease.provider.to_string()).or_default() += 1;
        }
        (leases.len(), counts)
    }
}

impl NativeIngress {
    /// 在注册提供端的授权范围中独占 TCP 端口，端口 0 从可用资源自动选择。
    ///
    /// # Errors
    ///
    /// 入口未启用、提供端无权接入、端口受限或占用、容量用尽或底层操作失败时返回错误。
    ///
    /// # Cancel safety
    ///
    /// 调用取消或丢弃返回的租约时释放本次预留。
    pub async fn reserve_compat_tcp(
        &self,
        state: &State,
        owner: &str,
        provider: &str,
        requested: u16,
    ) -> Result<CompatPort<TcpListener>, CompatPortError> {
        self.reserve_compat(
            state,
            owner,
            provider,
            requested,
            Kind::Tcp,
            tunnel_transport::bind_tcp_listener,
        )
        .await
    }

    /// 在注册提供端的授权范围中独占 UDP 端口，端口 0 从可用资源自动选择。
    ///
    /// 错误和取消语义与 [TCP 端口预留](Self::reserve_compat_tcp) 相同。
    pub async fn reserve_compat_udp(
        &self,
        state: &State,
        owner: &str,
        provider: &str,
        requested: u16,
    ) -> Result<CompatPort<UdpSocket>, CompatPortError> {
        self.reserve_compat(
            state,
            owner,
            provider,
            requested,
            Kind::Udp,
            tunnel_transport::bind_udp_listener,
        )
        .await
    }

    /// 返回仍持有套接字的兼容协议端口，以 TCP 和 UDP 两个标志表示。
    pub fn compat_port_occupation(&self) -> HashMap<u16, (bool, bool)> {
        self.compat_ports.occupation()
    }

    /// 检查兼容入口是否仍持有指定端口和协议的套接字。
    pub fn compat_port_occupied(&self, port: u16, kind: Kind) -> bool {
        self.compat_ports.occupied(port, kind)
    }

    /// 复验提供端身份和资源授权，绑定成功后才登记租约。
    async fn reserve_compat<T>(
        &self,
        state: &State,
        owner: &str,
        provider: &str,
        requested: u16,
        kind: Kind,
        bind: fn(SocketAddr) -> io::Result<T>,
    ) -> Result<CompatPort<T>, CompatPortError> {
        let config = self.config().ok_or(CompatPortError::Disabled)?;
        if requested != 0 && !config.allows_port(requested) {
            return Err(CompatPortError::OutsideRange);
        }

        // 与原生及 Web 映射的授权、持久化和绑定使用同一写锁。
        let _gate = state.mapping_gate.write().await;
        if !state
            .db
            .owns_client(owner, provider)
            .await
            .map_err(CompatPortError::Storage)?
            || state
                .db
                .device_admission_blocked(provider)
                .await
                .map_err(CompatPortError::Storage)?
        {
            return Err(CompatPortError::ProviderDenied);
        }
        self.check_compat_capacity(provider).await?;
        if requested != 0 {
            if !state
                .db
                .provider_port_permitted(owner, provider, requested)
                .await
                .map_err(CompatPortError::Storage)?
            {
                return Err(CompatPortError::PoolDenied);
            }
            let entry = state
                .db
                .port_pool_entry(requested)
                .await
                .map_err(CompatPortError::Storage)?
                .ok_or(CompatPortError::PoolDenied)?;
            if occupied((entry.tcp_allocated, entry.udp_allocated), kind)
                || self.compat_port_occupied(requested, kind)
            {
                return Err(CompatPortError::Occupied);
            }
            let socket =
                bind(SocketAddr::new(config.ip, requested)).map_err(CompatPortError::Bind)?;
            return Ok(self
                .compat_ports
                .register(requested, kind, owner, provider, socket));
        }

        let live = self.compat_port_occupation();
        let candidates = state
            .db
            .available_ports(owner, provider, kind.name())
            .await
            .map_err(CompatPortError::Storage)?;
        for (index, entry) in candidates.into_iter().enumerate() {
            if index % 128 == 127 {
                tokio::task::yield_now().await;
            }
            let port = entry.port;
            if !config.allows_port(port)
                || occupied(live.get(&port).copied().unwrap_or_default(), kind)
            {
                continue;
            }
            match bind(SocketAddr::new(config.ip, port)) {
                Ok(socket) => {
                    return Ok(self
                        .compat_ports
                        .register(port, kind, owner, provider, socket));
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

    /// 调用方持有映射写锁，通知所有已失去授权或无法完成授权检查的租约。
    pub(super) async fn reconcile_compat_ports(&self, state: &State) -> anyhow::Result<()> {
        // 控制会话通过设备登记接收设备撤销。此处只复验端口授权。
        let leases = self
            .compat_ports
            .leases()
            .into_iter()
            .filter(|lease| !*lease.revoked.borrow());
        let mut rechecks = stream::iter(leases)
            .map(|lease| async move {
                let permitted = state
                    .db
                    .provider_port_permitted(&lease.owner, &lease.provider, lease.port)
                    .await;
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
