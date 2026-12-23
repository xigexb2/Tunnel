//! 在端口转发环境下为客户端配置计算实际可达的网关地址。
//!
//! author: xigexb
//! data: 2026-12-12T13:37:33+08:00
//! since: 0.0.2

use std::num::NonZeroU16;
use tunnel_management::ClientPublicEndpoints;

/// 未指定外部端口时，导出文件沿用对应入口的监听端口。
#[derive(Clone, clap::Args)]
pub(super) struct Ports {
    /// 客户端访问共享控制入口时使用的公网 TCP 端口。
    #[arg(long)]
    advertised_control_port: Option<NonZeroU16>,
    /// 原生客户端访问 HTTP/3 领证入口时使用的公网 UDP 端口。
    #[arg(long)]
    advertised_web_port: Option<NonZeroU16>,
    /// 客户端使用 QUIC 工作中继时访问的公网 UDP 端口。
    #[arg(long)]
    advertised_quic_port: Option<NonZeroU16>,
    /// 客户端使用 TLS 工作中继时访问的公网 TCP/UDP 端口。
    #[arg(long)]
    advertised_relay_port: Option<NonZeroU16>,
    /// 客户端使用 KCP 工作中继时访问的公网 UDP 端口。
    #[arg(long)]
    advertised_kcp_port: Option<NonZeroU16>,
}

impl Ports {
    /// 使用网关证书所属的主机名，覆盖部署者显式公布的外部端口。
    pub(super) fn resolve(
        &self,
        host: &str,
        control: u16,
        web: u16,
        relay: u16,
        _quic: u16,
        kcp: u16,
    ) -> ClientPublicEndpoints {
        ClientPublicEndpoints {
            host: host.to_owned(),
            control: self
                .advertised_control_port
                .map_or(control, NonZeroU16::get),
            web: self.advertised_web_port.map_or(web, NonZeroU16::get),
            relay: self.advertised_relay_port.map_or(relay, NonZeroU16::get),
            // 保留 None，FRP 独立 QUIC 监听才能继续使用自身端口；Native 导出会回退到 relay 端口。
            quic: self.advertised_quic_port.map(NonZeroU16::get),
            kcp: self.advertised_kcp_port.map_or(kcp, NonZeroU16::get),
        }
    }
}
