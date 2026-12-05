//! 网关仅为专用工作中继启用这些传输参数。

use anyhow::Result;
use clap::Args;
use std::{net::SocketAddr, time::Duration};
use tunnel_session::{RelayProtocol, State};
use tunnel_transport::RelayTransportTuning;

/// 适用于工作中继的网关传输开关和容量参数
#[derive(Args, Clone)]
pub(super) struct ServerTuningArgs {
    /// 专用中继握手期限（毫秒）
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u32).range(100..=30000))]
    relay_handshake_timeout_ms: u32,
    /// 网关等待提供端绑定工作票据的时间（毫秒）
    #[arg(long, default_value_t = 8000, value_parser = clap::value_parser!(u32).range(100..=30000))]
    relay_ticket_timeout_ms: u32,
    /// 专用工作中继 TCP 空闲多久开始保活，0 表示关闭
    #[arg(long, default_value_t = 0)]
    relay_tcp_keepalive_secs: u16,
    /// QUIC 工作中继空闲超时（秒）
    #[arg(long, default_value_t = 300)]
    relay_quic_idle_timeout_secs: u16,
    /// QUIC 保活间隔（秒），0 表示关闭
    #[arg(long)]
    relay_quic_keepalive_secs: Option<u16>,
    /// 每条 QUIC 工作连接可接收的并发双向流
    #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u16).range(1..=256))]
    pub(super) relay_quic_max_streams: u16,
    /// KCP 工作中继 MTU（字节）
    #[arg(long, default_value_t = 1200)]
    relay_kcp_mtu: u16,
    /// KCP 工作中继空闲超时（秒）
    #[arg(long, default_value_t = 300)]
    relay_kcp_idle_timeout_secs: u16,
}

/// 按监听可用性登记可供客户端选择的工作中继协议
pub(super) fn enable_protocols(
    state: &mut State,
    configured: [Option<SocketAddr>; 4],
) -> Result<()> {
    for (address, protocol) in configured.into_iter().zip([
        RelayProtocol::Tcp,
        RelayProtocol::Kcp,
        RelayProtocol::Quic,
        RelayProtocol::Websocket,
    ]) {
        if address.is_some() {
            state.relay_protocols.insert(protocol)?;
        }
    }
    Ok(())
}

impl ServerTuningArgs {
    /// 将启动参数注入本代次的转发状态
    pub(super) fn apply(&self, state: &mut State) {
        state.relay_tcp_keepalive_secs = self.relay_tcp_keepalive_secs;
        state.relay_handshake_timeout =
            Duration::from_millis(u64::from(self.relay_handshake_timeout_ms));
        state.relay_ticket_timeout = Duration::from_millis(u64::from(self.relay_ticket_timeout_ms));
    }

    /// 从启动参数构造中继传输调优配置
    pub(super) fn transport(&self) -> RelayTransportTuning {
        RelayTransportTuning {
            tcp_keepalive_secs: self.relay_tcp_keepalive_secs,
            quic_idle_timeout_secs: self.relay_quic_idle_timeout_secs,
            quic_keepalive_secs: self.relay_quic_keepalive_secs,
            kcp_mtu: self.relay_kcp_mtu,
            kcp_idle_timeout_secs: self.relay_kcp_idle_timeout_secs,
        }
    }
}
