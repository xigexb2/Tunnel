//! 兼容业务监听端口的精确预留与自动分配。

use super::{
    CompatPort, CompatPortError, CompatPortPolicy, NativeIngress, PortAccess, allocated, occupied,
};
use std::{collections::HashMap, io, net::SocketAddr};
use tokio::net::{TcpListener, UdpSocket};
use tunnel_protocol::Kind;
use tunnel_session::State;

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
    /// # 错误
    ///
    /// 入口未启用、端口受限或占用、容量用尽或底层操作失败时返回错误。
    ///
    /// # 取消安全性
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
    /// # 错误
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
}
