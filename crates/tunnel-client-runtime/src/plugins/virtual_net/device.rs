//! 创建非持久 TUN 和显式对端主机路由，生命周期与接口句柄绑定

use super::Addresses;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::packets::MTU;
use std::io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::net::IpAddr;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) struct Device {
    interface: tun_rs::AsyncDevice,
    ipv6_route: Option<route_manager::Route>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Device {
    pub(super) fn open(addresses: Addresses) -> io::Result<Self> {
        let [local, peer] = addresses.endpoints();
        let builder = tun_rs::DeviceBuilder::new()
            .mtu(MTU as u16)
            .packet_information(false);
        #[cfg(target_os = "linux")]
        let builder = builder.tx_queue_len(64);
        #[cfg(target_os = "macos")]
        let builder = builder.associate_route(false).persist(false);
        let builder = match (local, peer) {
            (IpAddr::V4(local), IpAddr::V4(peer)) => builder.ipv4(local, 32, Some(peer)),
            (IpAddr::V6(local), IpAddr::V6(_)) => builder.ipv6(local, 128),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "虚拟接口地址族不一致",
                ));
            }
        };
        let interface = builder.build_async()?;
        let name = interface.name()?;
        let ipv6_route = if peer.is_ipv6() {
            let route = route_manager::Route::new(peer, 128).with_if_index(interface.if_index()?);
            route_manager::RouteManager::new()?.add(&route)?;
            Some(route)
        } else {
            // IPv4 点到点地址由内核生成对应的 /32 链路路由
            None
        };
        tracing::info!(interface = %name, %local, %peer, "虚拟接口已就绪");
        Ok(Self {
            interface,
            ipv6_route,
        })
    }

    pub(super) async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.interface.recv(buffer).await
    }

    pub(super) async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        self.interface.send(packet).await
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for Device {
    fn drop(&mut self) {
        // 关闭接口之前删除本实例登记的 IPv6 路由，接口关闭会回收内核直连路由
        if let Some(route) = &self.ipv6_route
            && let Err(error) =
                route_manager::RouteManager::new().and_then(|mut manager| manager.delete(route))
        {
            tracing::debug!(%error, "虚拟接口路由已消失或由内核完成回收");
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) struct Device;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl Device {
    pub(super) fn open(_: Addresses) -> io::Result<Self> {
        Err(Self::unsupported())
    }

    pub(super) async fn recv(&self, _: &mut [u8]) -> io::Result<usize> {
        Err(Self::unsupported())
    }

    pub(super) async fn send(&self, _: &[u8]) -> io::Result<usize> {
        Err(Self::unsupported())
    }

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "当前平台没有虚拟网络接口支持")
    }
}
