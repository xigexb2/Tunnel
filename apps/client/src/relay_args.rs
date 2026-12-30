//! 提供端子命令的工作中继参数。

use clap::Args;
use tunnel_client_runtime::{RelayClientTuning, RelayTransportTuning};

/// 客户端的公网和工作中继参数，运行前转换为连接配置
#[derive(Args)]
pub(super) struct ClientTuningArgs {
    /// 认证工作中继的总拨号预算（毫秒）
    #[arg(long, default_value_t = 10000)]
    pub(super) relay_dial_timeout_ms: u32,
    /// 无活跃流的复用连接和备用连接保留时间（毫秒）
    #[arg(long, default_value_t = 3000)]
    pub(super) relay_pool_idle_ms: u16,
    /// 扩容冷却时间、备用连接需求采样窗口与初始退避间隔（毫秒）
    #[arg(long, default_value_t = 500)]
    pub(super) relay_pool_refill_ms: u16,
    /// 提供端每条 Yamux 承载最多累计打开的工作流数
    #[arg(long, default_value_t = 32)]
    pub(super) relay_yamux_max_streams: u8,
    /// 工作中继 TCP 空闲多久开始保活，0 表示关闭
    #[arg(long, default_value_t = 0)]
    pub(super) relay_tcp_keepalive_secs: u16,
    /// QUIC 工作中继空闲超时（秒）
    #[arg(long, default_value_t = 300)]
    pub(super) relay_quic_idle_timeout_secs: u16,
    /// QUIC 保活间隔（秒），0 表示关闭
    #[arg(long)]
    pub(super) relay_quic_keepalive_secs: Option<u16>,
    /// KCP 工作中继 MTU（字节）
    #[arg(long, default_value_t = 1200)]
    pub(super) relay_kcp_mtu: u16,
    /// KCP 工作中继空闲超时（秒）
    #[arg(long, default_value_t = 300)]
    pub(super) relay_kcp_idle_timeout_secs: u16,
}

impl From<ClientTuningArgs> for RelayClientTuning {
    fn from(args: ClientTuningArgs) -> Self {
        Self {
            dial_timeout_ms: args.relay_dial_timeout_ms,
            pool_idle_ms: args.relay_pool_idle_ms,
            pool_refill_ms: args.relay_pool_refill_ms,
            yamux_max_streams: args.relay_yamux_max_streams,
            transport: RelayTransportTuning {
                tcp_keepalive_secs: args.relay_tcp_keepalive_secs,
                quic_idle_timeout_secs: args.relay_quic_idle_timeout_secs,
                quic_keepalive_secs: args.relay_quic_keepalive_secs,
                kcp_mtu: args.relay_kcp_mtu,
                kcp_idle_timeout_secs: args.relay_kcp_idle_timeout_secs,
            },
        }
    }
}
