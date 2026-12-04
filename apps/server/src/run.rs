//! 服务端启动参数与生命周期模块。

use crate::{DatabaseArgs, metrics};
use clap::Args;
use rustls::pki_types::ServerName;
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};
use tunnel_protocol::relay_protocol::DEFAULT_KCP_RELAY_PORT;
use tunnel_session as state;
use zeroize::Zeroizing;

mod bootstrap;
pub(crate) use bootstrap::verify_recovery_material;
mod enrollment;
mod gateway_ha;
mod generation;
mod hooks;
mod ingress;
mod mqtt;
mod relay_args;
pub(crate) mod signal;
pub(crate) use gateway_ha::Readiness as GatewayReadiness;
mod supervisor;
use ingress::DeviceWebArgs;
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
    /// 必填。填写客户端连接的网关域名或 IP，用于网关证书和默认 XTCP 探测地址。
    #[arg(long, value_parser = gateway_host)]
    host: String,
    /// 访问端 TCP 与 UDP 共用的业务端口
    #[arg(long, default_value = "0.0.0.0:9653")]
    gateway: SocketAddr,
    /// 设备控制入口
    #[arg(long, default_value = "0.0.0.0:9651")]
    control: SocketAddr,
    #[command(flatten)]
    hooks: hooks::HookArgs,
    #[command(flatten)]
    device_web: DeviceWebArgs,
    /// 提供端 TCP 工作中继入口，默认在同号 UDP 端口提供 QUIC
    #[arg(long, default_value = "0.0.0.0:9652")]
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
    /// 覆盖公布给客户端的探测地址，默认使用网关主机名和端口
    #[arg(long)]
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
    #[arg(long)]
    https_terminate: Option<SocketAddr>,
    /// 使用 QUIC 终止 HTTP/3 的 UDP 监听，可与 TCP HTTPS 同端口号
    #[arg(long)]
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
    /// 原生业务端口监听地址
    #[arg(long, default_value = "0.0.0.0")]
    native_bind: IpAddr,
    /// 同机独立 SSH 网关的认证入口，用于排除原生资源端口冲突
    #[arg(long, env = "TUNNEL_SSH_GATEWAY_LISTEN")]
    ssh_gateway_listen: Option<SocketAddr>,
    /// 单个提供端可同时启用的原生端口映射数，0 表示不设设备级上限
    #[arg(long)]
    native_max_ports_per_provider: Option<usize>,
    /// 管理台与管理 API 的 TCP HTTP 和 UDP HTTP/3 共用地址
    #[arg(long, default_value = "0.0.0.0:9650")]
    admin: SocketAddr,
    /// 经受信 HTTPS 入口访问管理台时，为会话设置 Secure 属性
    #[arg(long, env = "TUNNEL_ADMIN_SECURE_COOKIE")]
    admin_secure_cookie: bool,
    /// 用于保护网关与凭据轮换的管理员验证配置
    #[arg(long, env = "TUNNEL_ROTATION_AUTH_FILE")]
    rotation_auth_file: Option<PathBuf>,
    /// 用于 DNS-01 证书签发及续签的 lego 可执行文件。
    #[arg(long, env = "TUNNEL_ACME_LEGO")]
    acme_lego: Option<PathBuf>,
    /// 使用隔离的 ACME 测试账户和 Let's Encrypt 测试环境。
    #[arg(long, env = "TUNNEL_ACME_STAGING", requires_if("true", "acme_lego"))]
    acme_staging: bool,
    #[command(flatten)]
    metrics: metrics::Args,
    /// 持久化待确认的流量统计批次，目录由单个服务进程独占
    #[arg(long, env = "TUNNEL_FLOW_JOURNAL", value_name = "DIR")]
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

impl RunArgs {
    pub(crate) fn select_admin_password(
        &mut self,
        configured: Option<Zeroizing<String>>,
        prefer_file: bool,
    ) {
        self.bootstrap
            .select_admin_password(configured, prefer_file);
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
