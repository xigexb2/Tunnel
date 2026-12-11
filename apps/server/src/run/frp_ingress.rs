//! FRP 控制身份与 Tunnel 业务端口授权。
//!
//! 创建时间：2026-12-11T21:03:09+08:00
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, watch},
};
use tunnel_frp::NewProxy;
use tunnel_gateway::{CompatPort, NativeIngress};
use tunnel_session::{DeviceUse, State};

pub(super) struct FrpIngress {
    state: Arc<State>,
    native: Arc<NativeIngress>,
    provider: String,
    tcp_groups: Mutex<HashMap<String, TcpGroup>>,
}

/// 已完成认证的提供端、归属账号和会话吊销登记
#[derive(Clone)]
pub(super) struct FrpIdentity {
    pub(super) owner: String,
    pub(super) provider: String,
    device_use: DeviceUse,
}

impl FrpIdentity {
    /// 等待提供端或其归属账号撤销当前会话的访问权
    pub(super) async fn cancelled(&self) {
        self.device_use.cancelled().await;
    }
}

/// 成功绑定的业务套接字和对应的端口池租约
pub(super) enum FrpReservation {
    Tcp(Arc<FrpTcpPort>),
    Udp(CompatPort<UdpSocket>),
}

impl FrpReservation {
    /// 返回上游 FRP 响应使用的 `:端口` 地址
    pub(super) fn address(&self) -> String {
        let port = match self {
            Self::Tcp(port) => port.lease.port(),
            Self::Udp(lease) => lease.port(),
        };
        format!(":{port}")
    }
}

/// 由独立代理或同组代理持有的 TCP 套接字租约
pub(super) struct FrpTcpPort {
    lease: CompatPort<TcpListener>,
    accept_turn: Mutex<()>,
}

struct TcpGroup {
    port: Weak<FrpTcpPort>,
    requested: u16,
    key_digest: [u8; 32],
}

impl FrpTcpPort {
    /// 共享监听时，每个成员按进入等待队列的顺序领取一条连接
    pub(super) async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let _turn = self.accept_turn.lock().await;
        tunnel_transport::accept_tcp(self.lease.socket()).await
    }

    /// 返回所有成员共用的端口撤销信号
    pub(super) fn revoked(&self) -> watch::Receiver<bool> {
        self.lease.revoked()
    }
}

impl FrpIngress {
    /// 固定部署认证凭据对应的 Tunnel 提供端
    pub(super) fn new(state: Arc<State>, native: Arc<NativeIngress>, provider: String) -> Self {
        Self {
            state,
            native,
            provider,
            tcp_groups: Mutex::default(),
        }
    }

    /// 调用方先完成 FRP token 认证，再解析部署配置指定的提供端归属
    pub(super) async fn authenticate(&self) -> Result<FrpIdentity> {
        let _guard = self.state.mapping_gate.read().await;
        // 在查询持久准入状态前登记，避免会话错过并发撤销。
        let device_use = self.state.register_device_use(&self.provider);
        let owner = self
            .state
            .db
            .device_owner(&self.provider)
            .await
            .context("读取 FRP 提供端归属失败")?
            .context("FRP 提供端未授权")?;
        let identity = FrpIdentity {
            owner,
            provider: self.provider.clone(),
            device_use,
        };
        self.check_device(&identity).await?;
        Ok(identity)
    }

    /// 按当前所有权和准入状态授权使用共享入口的代理
    pub(super) async fn authorize(&self, identity: &FrpIdentity) -> Result<()> {
        let _guard = self.state.mapping_gate.read().await;
        self.check_identity(identity).await
    }

    /// 注册域名路由前复验该提供端对共享端口的使用权限。
    pub(super) async fn authorize_public(&self, identity: &FrpIdentity, port: u16) -> Result<()> {
        let _guard = self.state.mapping_gate.read().await;
        self.check_identity(identity).await?;
        ensure!(
            self.state
                .db
                .provider_port_permitted(&identity.owner, &identity.provider, port)
                .await
                .context("读取 FRP 共享端口授权失败")?,
            "FRP 共享端口未授权"
        );
        Ok(())
    }

    /// 在映射读锁内核对设备的当前归属和准入状态
    async fn check_identity(&self, identity: &FrpIdentity) -> Result<()> {
        ensure!(
            identity.provider == self.provider
                && self
                    .state
                    .db
                    .owns_client(&identity.owner, &identity.provider)
                    .await
                    .context("读取 FRP 提供端归属失败")?,
            "FRP 提供端未授权"
        );
        self.check_device(identity).await
    }

    /// 仅为配置地址的指定端口申请共享 FRP 业务监听租约
    pub(super) async fn reserve_public(
        &self,
        identity: &FrpIdentity,
        address: SocketAddr,
    ) -> Result<CompatPort<TcpListener>> {
        let config = self.native.config().context("FRP 业务端口池未启用")?;
        ensure!(address.port() != 0, "FRP 共享业务入口必须指定非零端口");
        ensure!(
            address == SocketAddr::new(config.ip, address.port()),
            "FRP 共享业务入口的监听地址须与 native_bind 一致"
        );
        self.reserve_tcp(identity, address.port()).await
    }

    /// 复验持久准入状态和当前设备登记的撤销信号
    async fn check_device(&self, identity: &FrpIdentity) -> Result<()> {
        ensure!(
            !self
                .state
                .db
                .device_admission_blocked(&identity.provider)
                .await
                .context("读取 FRP 提供端准入状态失败")?
                && !identity.device_use.is_revoked(),
            "FRP 提供端未授权"
        );
        Ok(())
    }

    /// 保留注册时绑定的套接字。零端口由端口池选择，其他端口按原请求匹配
    ///
    /// # Cancel safety
    ///
    /// 调用者持有返回值期间保持端口占用。取消或丢弃返回值会释放本次租约。
    pub(super) async fn install(
        &self,
        identity: &FrpIdentity,
        proxy: &NewProxy,
    ) -> Result<FrpReservation> {
        self.check_session(identity)?;
        let requested = u16::try_from(proxy.remote_port).context("FRP remote_port 无效")?;
        let reservation = match proxy.proxy_type.as_str() {
            "tcp" => FrpReservation::Tcp(self.install_tcp(identity, proxy, requested).await?),
            // FRP 的 UDP 代理始终独立申请端口，即使公共代理参数中携带分组字段。
            "udp" => FrpReservation::Udp(
                self.native
                    .reserve_compat_udp(&self.state, &identity.owner, &identity.provider, requested)
                    .await?,
            ),
            _ => bail!("FRP 业务端口要求 tcp 或 udp 代理"),
        };
        self.check_session(identity)?;
        Ok(reservation)
    }

    /// 独立创建套接字，或加入具有相同端口参数和组密钥的 TCP 分组
    async fn install_tcp(
        &self,
        identity: &FrpIdentity,
        proxy: &NewProxy,
        requested: u16,
    ) -> Result<Arc<FrpTcpPort>> {
        if proxy.group.is_empty() {
            return Ok(Arc::new(FrpTcpPort {
                lease: self.reserve_tcp(identity, requested).await?,
                accept_turn: Mutex::default(),
            }));
        }
        ensure!(
            proxy.group.len() <= 256 && !proxy.group.chars().any(char::is_control),
            "FRP TCP 分组名称无效"
        );
        let key_digest = Sha256::digest(proxy.group_key.as_bytes()).into();
        let mut groups = self.tcp_groups.lock().await;
        groups.retain(|_, group| group.port.strong_count() != 0);
        if let Some(group) = groups.get(&proxy.group)
            && let Some(port) = group.port.upgrade()
        {
            ensure!(port.lease.owner() == identity.owner, "FRP TCP 分组未授权");
            ensure!(
                group.requested == requested,
                "FRP TCP 分组的 remote_port 不一致"
            );
            ensure!(group.key_digest == key_digest, "FRP TCP 分组密钥不匹配");
            self.authorize_group_port(identity, &port).await?;
            return Ok(port);
        }
        let port = Arc::new(FrpTcpPort {
            lease: self.reserve_tcp(identity, requested).await?,
            accept_turn: Mutex::default(),
        });
        // 分组表只记录弱引用，最后一个成员撤销后直接释放监听和配额。
        groups.insert(
            proxy.group.clone(),
            TcpGroup {
                port: Arc::downgrade(&port),
                requested,
                key_digest,
            },
        );
        Ok(port)
    }

    /// 加入活动分组前，复验共享端口的授权和撤销状态
    async fn authorize_group_port(&self, identity: &FrpIdentity, port: &FrpTcpPort) -> Result<()> {
        let _guard = self.state.mapping_gate.read().await;
        self.check_identity(identity).await?;
        ensure!(
            self.state
                .db
                .provider_port_permitted(&identity.owner, &identity.provider, port.lease.port())
                .await
                .context("读取 FRP TCP 分组端口授权失败")?
                && !*port.revoked().borrow(),
            "FRP TCP 分组端口未授权"
        );
        Ok(())
    }

    /// 申请一个 TCP 租约，预留时核对设备归属及端口配额
    async fn reserve_tcp(
        &self,
        identity: &FrpIdentity,
        requested: u16,
    ) -> Result<CompatPort<TcpListener>> {
        self.check_session(identity)?;
        let lease = self
            .native
            .reserve_compat_tcp(&self.state, &identity.owner, &identity.provider, requested)
            .await?;
        self.check_session(identity)?;
        Ok(lease)
    }

    /// 检查会话使用本入口的提供端并且尚未撤销
    fn check_session(&self, identity: &FrpIdentity) -> Result<()> {
        ensure!(
            identity.provider == self.provider && !identity.device_use.is_revoked(),
            "FRP 提供端未授权"
        );
        Ok(())
    }
}
