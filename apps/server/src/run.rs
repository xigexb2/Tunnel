//! 服务端启动参数与生命周期模块。

use crate::{DatabaseArgs, metrics};
use clap::Args;
use std::{
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    path::PathBuf,
};
use tunnel_session as state;

mod bootstrap;
pub(crate) use bootstrap::verify_recovery_material;
mod gateway_ha;
mod generation;
mod hooks;
mod ingress;
mod relay_args;
pub(crate) mod signal;
pub(crate) use gateway_ha::Readiness as GatewayReadiness;
mod supervisor;
use ingress::{DeviceWebArgs, parse_native_ports};
pub(crate) use supervisor::supervise;

#[derive(Args, Clone)]
#[command(group(clap::ArgGroup::new("https_identity").args([
    "https_identity_pem",
    "https_identity_chain_pem",
])))]
pub(crate) struct RunArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    #[command(flatten)]
    gateway_ha: gateway_ha::Args,
    #[command(flatten)]
    bootstrap: bootstrap::BootstrapArgs,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// WSS 访问端业务入口
    #[arg(long, default_value = "127.0.0.1:8989")]
    gateway: SocketAddr,
    /// 设备控制入口
    #[arg(long, default_value = "127.0.0.1:8990")]
    control: SocketAddr,
    #[command(flatten)]
    hooks: hooks::HookArgs,
    #[command(flatten)]
    device_web: DeviceWebArgs,
    /// WSS 提供端工作连接入口
    #[arg(long, default_value = "127.0.0.1:8991")]
    relay: SocketAddr,
    /// 可选的独立设备注册入口
    #[arg(long)]
    enroll: Option<SocketAddr>,
    /// 报名客户端根 CA 文件，优先于托管材料中的公开报名根
    #[arg(long, requires = "enroll")]
    enrollment_client_ca: Option<PathBuf>,
    /// 独立 QUIC 工作连接监听地址
    #[arg(long)]
    quic_relay: Option<SocketAddr>,
    /// 独立 KCP 工作连接监听地址
    #[arg(long)]
    kcp_relay: Option<SocketAddr>,
    /// 独立 TCP/TLS 工作连接监听地址
    #[arg(long)]
    tcp_relay: Option<SocketAddr>,
    /// 外层 WebSocket、内层双向 TLS 工作连接监听地址
    #[arg(long)]
    ws_tls_relay: Option<SocketAddr>,
    #[command(flatten)]
    relay_tuning: relay_args::ServerTuningArgs,
    /// 可选的 XTCP UDP 探测入口
    #[arg(long)]
    p2p_probe: Option<SocketAddr>,
    /// 客户端可访问的探测地址，通配监听必须显式指定
    #[arg(long, requires = "p2p_probe")]
    p2p_advertise: Option<SocketAddr>,
    /// HTTP 域名代理监听地址
    #[arg(long)]
    http_proxy: Option<SocketAddr>,
    /// 按 SNI 路由的 HTTPS 透传监听地址
    #[arg(long)]
    https_proxy: Option<SocketAddr>,
    /// HTTP CONNECT 代理监听地址
    #[arg(long)]
    tcpmux_proxy: Option<SocketAddr>,
    /// HTTPS 终止监听地址，解密后使用 HTTP 域名路由
    #[arg(long, requires = "https_identity")]
    https_terminate: Option<SocketAddr>,
    /// 使用 QUIC 终止 HTTP/3 的 UDP 监听，可与 TCP HTTPS 同端口号
    #[arg(long, requires = "https_identity")]
    https_http3: Option<SocketAddr>,
    /// 包含业务证书链和私钥的 PEM 文件，使用完整文件原子替换
    #[arg(long)]
    https_identity_pem: Option<PathBuf>,
    /// 外部签发器发布的公网证书链，例如 ACME 的 fullchain.pem
    #[arg(long, requires = "https_identity_key_pem")]
    https_identity_chain_pem: Option<PathBuf>,
    /// 外部签发器发布的公网私钥，例如 ACME 的 privkey.pem
    #[arg(long, requires = "https_identity_chain_pem")]
    https_identity_key_pem: Option<PathBuf>,
    /// 预先绑定公网专用入口，允许无启用的公网路由时继续监听
    #[arg(long)]
    public_listen_always: bool,
    /// 公网 TCP 业务入口信任的上游代理 IP，可重复指定。
    #[arg(long)]
    public_trusted_proxy_ip: Vec<IpAddr>,
    /// 原生 TCP 端口信任的上游代理 IP，可重复指定。
    #[arg(long)]
    native_trusted_proxy_ip: Vec<IpAddr>,
    /// 启用原生业务端口并指定监听地址
    #[arg(long)]
    native_bind: Option<IpAddr>,
    /// 允许原生业务监听的端口，支持以逗号分隔多个端口或范围
    #[arg(long, requires = "native_bind", value_delimiter = ',', value_parser = parse_native_ports)]
    native_ports: Vec<RangeInclusive<u16>>,
    /// 单个提供端可同时启用的原生端口映射数，0 表示不设设备级上限
    #[arg(long, requires = "native_bind")]
    native_max_ports_per_provider: Option<usize>,
    /// 管理台和管理 API 的 HTTP 监听地址
    #[arg(long, default_value = "127.0.0.1:8443")]
    admin: SocketAddr,
    /// 经受信 HTTPS 入口访问管理台时，为会话设置 Secure 属性
    #[arg(long, env = "XIGEXB_ADMIN_SECURE_COOKIE")]
    admin_secure_cookie: bool,
    /// 管理接口信任的 HTTP 反向代理 IP 或 CIDR，可重复指定
    #[arg(long, env = "XIGEXB_ADMIN_TRUSTED_PROXIES", value_delimiter = ',')]
    admin_trusted_proxies: Vec<String>,
    /// 用于保护网关与凭据轮换的管理员验证配置
    #[arg(long, env = "XIGEXB_ROTATION_AUTH_FILE")]
    rotation_auth_file: Option<PathBuf>,
    #[command(flatten)]
    metrics: metrics::Args,
    /// 持久化待确认的流量统计批次，目录由单个服务进程独占
    #[arg(long, env = "XIGEXB_FLOW_JOURNAL", value_name = "DIR")]
    flow_journal: Option<PathBuf>,
    /// 单个统计批次扫描的设备、凭据和映射组合数量
    #[arg(
        long,
        default_value_t = state::history::FLOW_BATCH_DEVICES_DEFAULT,
        value_parser = clap::value_parser!(u16).range(1..=i64::from(state::history::FLOW_BATCH_DEVICES_MAX))
    )]
    flow_batch_devices: u16,
    #[arg(long, default_value = "web/console/dist")]
    web: PathBuf,
}
