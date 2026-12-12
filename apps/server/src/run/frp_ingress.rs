//! FRP 业务代理的端口授权和监听租约。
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
use tunnel_gateway::{CompatPort, CompatPortPolicy, NativeIngress};
use tunnel_session::State;

pub(super) struct FrpIngress {
    state: Arc<State>,
    native: Arc<NativeIngress>,
    control: SocketAddr,
    policy: CompatPortPolicy,
    tcp_groups: Mutex<HashMap<String, TcpGroup>>,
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
    /// 协议会话按设备归属认证并发布在线状态。
    pub(super) fn state(&self) -> &State {
        &self.state
    }

    /// 保存部署端口授权和唯一可复用的控制地址。
    pub(super) fn new(
        state: Arc<State>,
        native: Arc<NativeIngress>,
        control: SocketAddr,
        policy: CompatPortPolicy,
    ) -> Self {
        Self {
            state,
            native,
            control,
            policy,
            tcp_groups: Mutex::default(),
        }
    }

    /// 复验当前端口仍符合部署端口授权。
    pub(super) async fn authorize_public(&self, port: u16) -> Result<()> {
        let _guard = self.state.mapping_gate.read().await;
        ensure!(
            self.policy
                .permits(&self.state.db, port)
                .await
                .context("读取 FRP 共享端口授权失败")?,
            "FRP 共享端口未授权"
        );
        Ok(())
    }

    /// 为独立的 FRP 业务监听地址申请指定端口租约。
    pub(super) async fn reserve_public(
        &self,
        address: SocketAddr,
    ) -> Result<CompatPort<TcpListener>> {
        let config = self.native.config().context("FRP 业务端口池未启用")?;
        ensure!(address.port() != 0, "FRP 共享业务入口必须指定非零端口");
        ensure!(
            address == SocketAddr::new(config.ip, address.port()),
            "FRP 共享业务入口的监听地址须与 native_bind 一致"
        );
        self.reserve_tcp(address.port()).await
    }

    /// 复用已绑定的 FRP 控制监听，只申请指定 TCP 端口的业务租约。
    pub(super) async fn reserve_shared_public(
        &self,
        address: SocketAddr,
    ) -> Result<CompatPort<()>> {
        ensure!(
            address == self.control,
            "FRP 共享业务入口须与控制监听地址一致"
        );
        Ok(self
            .native
            .reserve_shared_compat_tcp(&self.state, &self.policy, address)
            .await?)
    }

    /// 保留注册时绑定的套接字。零端口由端口池选择，其他端口按原请求匹配
    ///
    /// # Cancel safety
    ///
    /// 调用者持有返回值期间保持端口占用。取消或丢弃返回值会释放本次租约。
    pub(super) async fn install(&self, proxy: &NewProxy) -> Result<FrpReservation> {
        let requested = u16::try_from(proxy.remote_port).context("FRP remote_port 无效")?;
        let reservation = match proxy.proxy_type.as_str() {
            "tcp" => FrpReservation::Tcp(self.install_tcp(proxy, requested).await?),
            // FRP 的 UDP 代理始终独立申请端口，即使公共代理参数中携带分组字段。
            "udp" => FrpReservation::Udp(
                self.native
                    .reserve_compat_udp_with_policy(&self.state, &self.policy, requested)
                    .await?,
            ),
            _ => bail!("FRP 业务端口要求 tcp 或 udp 代理"),
        };
        Ok(reservation)
    }

    /// 独立创建套接字，或加入具有相同端口参数和组密钥的 TCP 分组
    async fn install_tcp(&self, proxy: &NewProxy, requested: u16) -> Result<Arc<FrpTcpPort>> {
        if proxy.group.is_empty() {
            return Ok(Arc::new(FrpTcpPort {
                lease: self.reserve_tcp(requested).await?,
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
            ensure!(
                group.requested == requested,
                "FRP TCP 分组的 remote_port 不一致"
            );
            ensure!(group.key_digest == key_digest, "FRP TCP 分组密钥不匹配");
            self.authorize_public(port.lease.port()).await?;
            ensure!(!*port.revoked().borrow(), "FRP TCP 分组端口已撤销");
            return Ok(port);
        }
        let port = Arc::new(FrpTcpPort {
            lease: self.reserve_tcp(requested).await?,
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

    async fn reserve_tcp(&self, requested: u16) -> Result<CompatPort<TcpListener>> {
        Ok(self
            .native
            .reserve_compat_tcp_with_policy(&self.state, &self.policy, requested)
            .await?)
    }
}
