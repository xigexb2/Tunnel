//! 服务端启动参数与生命周期模块。

use crate::{DatabaseArgs, metrics};
use anyhow::Result;
use clap::Args;
use rustls::pki_types::ServerName;
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};
use tunnel_protocol::{
    DEFAULT_CONTROL_PORT, DEFAULT_RELAY_PORT, DEFAULT_WEB_PORT,
    relay_protocol::DEFAULT_KCP_RELAY_PORT,
};
use tunnel_session as state;

mod activity;
mod advertised;
mod bootstrap;
mod compatibility;
pub(crate) use bootstrap::{AdminPasswordArgs, verify_recovery_material};
mod enrollment;
mod frp;
mod frp_ingress;
mod frp_transport;
mod frp_udp_transport;
mod generation;
mod hooks;
mod ingress;
mod mqtt;
mod neutrino;
mod relay_args;
pub(crate) mod signal;
mod supervisor;
mod upgrade;
use ingress::DeviceWebArgs;
pub(crate) use supervisor::supervise;

/// 从启动配置解析出的网关运行参数，由监督器按代次使用
#[derive(Args, Clone)]
pub(crate) struct RunArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    #[command(flatten)]
    bootstrap: bootstrap::BootstrapArgs,
    /// 必填。填写客户端连接的网关域名或 IP，用于网关证书和 XTCP 探测地址。
    #[arg(long, value_parser = gateway_host)]
    host: String,
    /// 访问端 TCP 与 UDP 共用的业务端口
    #[arg(long, default_value = "0.0.0.0:9653")]
    gateway: SocketAddr,
    /// 设备控制入口
    #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_CONTROL_PORT)))]
    control: SocketAddr,
    #[command(flatten)]
    advertised: advertised::Ports,
    #[command(flatten)]
    hooks: hooks::HookArgs,
    #[command(flatten)]
    device_web: DeviceWebArgs,
    /// 提供端 TCP 工作中继入口，默认在同号 UDP 端口提供 QUIC
    #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_RELAY_PORT)))]
    relay: SocketAddr,
    /// MQTT Broker 配置及服务端与客户端凭据引用文件
    #[arg(long, env = "TUNNEL_MQTT_PROFILES")]
    mqtt_profiles: Option<PathBuf>,
    /// 覆盖 QUIC 工作中继的 UDP 监听地址
    #[arg(long)]
    quic_relay: Option<SocketAddr>,
    /// KCP 工作中继的 UDP 监听地址
    #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_KCP_RELAY_PORT)))]
    kcp_relay: SocketAddr,
    /// 独立 TCP/TLS 工作连接监听地址
    #[arg(long)]
    tcp_relay: Option<SocketAddr>,
    /// 外层 WebSocket、内层双向 TLS 工作连接监听地址
    #[arg(long)]
    ws_tls_relay: Option<SocketAddr>,
    #[command(flatten)]
    relay_tuning: relay_args::ServerTuningArgs,
    /// 覆盖 XTCP 探测监听地址，默认与访问者 QUIC 共用 UDP
    #[arg(long)]
    p2p_probe: Option<SocketAddr>,
    /// 公网 TCP 业务入口信任的上游代理 IP，可重复指定。
    #[arg(long)]
    public_trusted_proxy_ip: Vec<IpAddr>,
    /// 原生 TCP 端口信任的上游代理 IP，可重复指定。
    #[arg(long)]
    native_trusted_proxy_ip: Vec<IpAddr>,
    /// 原生端口映射和共享业务路由的监听地址
    #[arg(long, default_value = "0.0.0.0")]
    native_bind: IpAddr,
    /// 同机独立 SSH 网关的认证入口，用于排除原生资源端口冲突
    #[arg(long, env = "TUNNEL_SSH_GATEWAY_LISTEN")]
    ssh_gateway_listen: Option<SocketAddr>,
    /// 单个提供端可同时启用的原生端口映射数，0 表示不设设备级上限
    #[arg(long)]
    native_max_ports_per_provider: Option<usize>,
    /// 管理台与管理 API 的 TCP HTTP 和 UDP HTTP/3 共用地址
    #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_WEB_PORT)))]
    admin: SocketAddr,
    /// 用于 DNS-01 证书签发及续签的 lego 可执行文件。
    #[arg(long, env = "TUNNEL_ACME_LEGO")]
    acme_lego: Option<PathBuf>,
    /// 使用隔离的 ACME 测试账户和 Let's Encrypt 测试环境。
    #[arg(long, env = "TUNNEL_ACME_STAGING", requires_if("true", "acme_lego"))]
    acme_staging: bool,
    #[command(flatten)]
    metrics: metrics::Args,
    /// 单个统计批次扫描的设备、凭据和映射组合数量
    #[arg(
        long,
        default_value_t = state::history::FLOW_BATCH_DEVICES_DEFAULT,
        value_parser = clap::value_parser!(u16).range(1..=i64::from(state::history::FLOW_BATCH_DEVICES_MAX))
    )]
    flow_batch_devices: u16,
    /// 独立 WAF worker 的本地管道路径。Linux/macOS 使用 Unix Socket，Windows 使用 Named Pipe。
    #[arg(long, env = "TUNNEL_WAF_WORKER_SOCKET")]
    waf_worker_socket: Option<PathBuf>,
    /// WAF worker 单请求超时，单位为毫秒。
    #[arg(long, env = "TUNNEL_WAF_WORKER_TIMEOUT_MS", default_value_t = 1_000, value_parser = clap::value_parser!(u64).range(100..=120_000))]
    waf_worker_timeout_ms: u64,
    /// WAF worker 单帧最大字节数。
    #[arg(long, env = "TUNNEL_WAF_WORKER_MAX_FRAME_BYTES", default_value_t = 8 * 1024 * 1024)]
    waf_worker_max_frame_bytes: usize,
    /// worker 不可用时是否回退到进程内引擎。
    #[arg(long, env = "TUNNEL_WAF_WORKER_FAIL_OPEN", default_value_t = false)]
    waf_worker_fail_open: bool,
}

impl RunArgs {
    /// 返回默认日志目录及需要与之隔离的 SQLite 数据目录
    pub(crate) fn log_paths(&self) -> Result<(PathBuf, Option<PathBuf>)> {
        match self.database.database {
            crate::Driver::Sqlite => {
                let data = self.database.data.resolve()?;
                Ok((tunnel_config::default_log_path(&data), Some(data)))
            }
            _ => Ok((
                tunnel_config::default_log_path(&tunnel_config::default_data_path()?),
                None,
            )),
        }
    }
}

fn gateway_host(value: &str) -> Result<String, &'static str> {
    if ServerName::try_from(value).is_err()
        || value.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified())
    {
        return Err("请填写客户端连接的网关域名或 IP，且不带协议或端口");
    }
    Ok(value.to_owned())
}
