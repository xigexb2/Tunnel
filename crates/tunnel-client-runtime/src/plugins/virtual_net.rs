//! 通过已授权的 STCP 映射建立一对 TUN 接口之间的私有主机路由

use crate::visitor;
use anyhow::{Context, Result, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{duplex, split},
    net::{TcpListener, TcpSocket},
    sync::watch,
    time::{sleep, timeout},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{Request, managed_visitors::Kind};
use tunnel_transport as wire;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::valid_listener;

mod auth;
mod device;
mod packets;

use device::Device;
use packets::TransferError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const AUTH_TIMEOUT: Duration = Duration::from_secs(4);
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);
const STABLE_TIME: Duration = Duration::from_secs(20);

/// 一个接口只收发明确配置的本端和对端地址
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addresses {
    local: IpAddr,
    peer: IpAddr,
}

impl Addresses {
    pub fn new(local: IpAddr, peer: IpAddr) -> Result<Self> {
        ensure!(
            local != peer && local.is_ipv4() == peer.is_ipv4() && overlay(local) && overlay(peer),
            "虚拟网络需要两个同族且不同的私有地址，支持 IPv4 私网、共享地址及 IPv6 ULA"
        );
        Ok(Self { local, peer })
    }

    pub fn endpoints(self) -> [IpAddr; 2] {
        [self.local, self.peer]
    }
}

fn overlay(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

pub fn validate_platform() -> Result<()> {
    ensure!(
        cfg!(any(target_os = "linux", target_os = "macos")),
        "虚拟网络仅支持 Linux 与 macOS"
    );
    Ok(())
}

pub struct Network {
    addresses: Addresses,
    key: Zeroizing<[u8; 32]>,
}

impl Network {
    pub fn new(addresses: Addresses, key: Zeroizing<[u8; 32]>) -> Self {
        Self { addresses, key }
    }

    fn open(&self) -> Result<Device> {
        Device::open(self.addresses).context("创建虚拟接口和主机路由，请检查 TUN 权限和地址冲突")
    }

    /// 先预留主机监听端口和 TUN，成功后才将目标提供给工作连接
    pub fn bind_provider(self, listen: SocketAddr) -> Result<Provider> {
        ensure!(
            valid_listener(listen),
            "虚拟网络提供端需要非零端口和本机可绑定的单播或通配地址"
        );
        let socket = if listen.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.bind(listen).context("绑定虚拟网络提供端")?;
        let listener = socket.listen(8)?;
        let device = self.open()?;
        Ok(Provider {
            network: self,
            listener,
            device,
        })
    }

    /// 访问端直接连接独立的设备业务入口，由网关校验 STCP 映射权限
    pub fn bind_visitor(self, path: String, grant: Uuid) -> Result<Visitor> {
        let device = self.open()?;
        Ok(Visitor {
            network: self,
            device,
            path,
            grant,
        })
    }
}

pub struct Provider {
    network: Network,
    listener: TcpListener,
    device: Device,
}

impl Provider {
    pub async fn serve(self) -> Result<()> {
        loop {
            let (mut socket, _) = wire::accept_tcp(&self.listener).await?;
            wire::tune_tcp(&socket);
            // 独立的双向认证防止普通回环连接直接注入虚拟网络数据包
            let authenticated = timeout(
                AUTH_TIMEOUT,
                auth::provider(&mut socket, &self.network.key, self.network.addresses),
            )
            .await;
            if !matches!(authenticated, Ok(Ok(()))) {
                tracing::debug!("虚拟网络提供端拒绝未认证连接");
                continue;
            }
            match packets::run(socket, &self.device, self.network.addresses).await {
                Err(TransferError::Device(error)) => return Err(error).context("虚拟接口读写失败"),
                Err(TransferError::Peer(error)) => tracing::debug!(%error, "虚拟网络连接已关闭"),
                Ok(()) => {}
            }
        }
    }
}

pub struct Visitor {
    network: Network,
    device: Device,
    path: String,
    grant: Uuid,
}

impl Visitor {
    pub async fn serve(
        self,
        config: Config,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
    ) -> Result<()> {
        let mut retry = RETRY_MIN;
        loop {
            let started = tokio::time::Instant::now();
            let active = identity.borrow().clone();
            match self.connect(&config, &active).await {
                Err(TransferError::Device(error)) => return Err(error).context("虚拟接口读写失败"),
                Err(TransferError::Peer(error)) => tracing::debug!(%error, "虚拟网络访问将重连"),
                Ok(()) => {}
            }
            if started.elapsed() >= STABLE_TIME {
                retry = RETRY_MIN;
            }
            sleep(retry).await;
            retry = (retry * 2).min(RETRY_MAX);
        }
    }

    async fn connect(
        &self,
        config: &Config,
        identity: &ActiveIdentity,
    ) -> Result<(), TransferError> {
        let request = Request::VisitManaged {
            kind: Kind::Stcp,
            grant: self.grant,
        };
        let socket = timeout(
            CONNECT_TIMEOUT,
            visitor::open(&config.endpoint, identity, &self.path, None, request),
        )
        .await
        .context("虚拟网络业务鉴权超时")
        .map_err(TransferError::Peer)?
        .map_err(TransferError::Peer)?;
        let (bridge, mut stream) = duplex(2 * (packets::MTU + 2));
        let (read, write) = split(bridge);
        let tunnel = wire::stream_bridge_metered(socket, read, write, |_| {}, |_| {});
        let transfer = async {
            timeout(
                AUTH_TIMEOUT,
                auth::visitor(&mut stream, &self.network.key, self.network.addresses),
            )
            .await
            .context("虚拟网络对端认证超时")
            .map_err(TransferError::Peer)?
            .map_err(TransferError::Peer)?;
            packets::run(stream, &self.device, self.network.addresses).await
        };
        tokio::select! {
            result = transfer => result,
            result = tunnel => result.map_err(TransferError::Peer),
        }
    }
}
