//! FRP 入口参数及专用端口声明。

use anyhow::{Context, Result, ensure};
use clap::{ArgAction, Args, ValueEnum};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tunnel_frp::WireProtocol;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum FrpWireProtocol {
    Auto,
    V1,
    V2,
}

impl FrpWireProtocol {
    pub(super) fn expected(self) -> Option<WireProtocol> {
        match self {
            Self::Auto => None,
            Self::V1 => Some(WireProtocol::V1),
            Self::V2 => Some(WireProtocol::V2),
        }
    }
}

#[derive(Args, Clone)]
pub(in crate::run) struct FrpArgs {
    /// 启用 FRP v0.72.0 客户端接入。
    #[arg(long, env = "TUNNEL_FRP_ENABLED")]
    pub(in crate::run) frp_enabled: bool,
    /// FRP TCP、WebSocket 和 WSS 控制入口。
    #[arg(long, default_value = "0.0.0.0:9657")]
    pub(super) frp_control: SocketAddr,
    /// FRP KCP 控制入口。
    #[arg(long)]
    pub(super) frp_kcp: Option<SocketAddr>,
    /// FRP QUIC 控制入口。
    #[arg(long)]
    pub(super) frp_quic: Option<SocketAddr>,
    /// FRP 协议版本，默认按连接识别。
    #[arg(long, value_enum, default_value = "auto")]
    pub(super) frp_wire_protocol: FrpWireProtocol,
    /// FRP 凭据所属的 Tunnel 提供端设备标识。
    #[arg(long, env = "TUNNEL_FRP_PROVIDER")]
    pub(in crate::run) frp_provider: Option<String>,
    /// FRP token 文件。token 验证模式下必填。
    #[arg(long, env = "TUNNEL_FRP_AUTH_TOKEN_FILE")]
    pub(super) frp_auth_token_file: Option<PathBuf>,
    /// FRP OIDC 验证策略 JSON，包含 issuer、audience 和 JWKS。
    #[arg(long, env = "TUNNEL_FRP_AUTH_OIDC_FILE")]
    pub(super) frp_auth_oidc_file: Option<PathBuf>,
    /// 可选。将 FRP OIDC 登录限制为指定主体（sub）。
    #[arg(long, env = "TUNNEL_FRP_AUTH_OIDC_SUBJECT")]
    pub(super) frp_auth_oidc_subject: Option<String>,
    /// 要求客户端启用 FRP HeartBeats 验证范围。
    #[arg(long)]
    pub(super) frp_auth_heartbeats: bool,
    /// 要求客户端启用 FRP NewWorkConns 验证范围。
    #[arg(long)]
    pub(super) frp_auth_new_work_conns: bool,
    /// FRP TCP、WebSocket、WSS 和 KCP 控制连接使用 Yamux。
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    pub(super) frp_tcp_mux: bool,
    /// FRP 应用心跳超时秒数。未配置时直连为 90 秒，复用连接使用传输层保活。零关闭。
    #[arg(long, value_parser = clap::value_parser!(u64).range(0..=86400))]
    pub(super) frp_heartbeat_timeout_secs: Option<u64>,
    /// 拒绝未使用 TLS 的 FRP 控制连接。
    #[arg(long)]
    pub(super) frp_tls_force: bool,
    /// FRP 服务端 TLS PEM 证书链。
    #[arg(long)]
    pub(super) frp_tls_cert_file: Option<PathBuf>,
    /// FRP 服务端 TLS PEM 私钥。
    #[arg(long)]
    pub(super) frp_tls_key_file: Option<PathBuf>,
    /// FRP 控制连接客户端证书的可信 PEM CA。
    #[arg(long)]
    pub(super) frp_tls_trusted_ca_file: Option<PathBuf>,
    /// FRP HTTP 虚拟主机业务入口。
    #[arg(long)]
    pub(super) frp_http: Option<SocketAddr>,
    /// FRP HTTPS SNI 透传业务入口。
    #[arg(long)]
    pub(super) frp_https: Option<SocketAddr>,
    /// FRP TCPMUX HTTP CONNECT 业务入口。
    #[arg(long)]
    pub(super) frp_tcpmux: Option<SocketAddr>,
    /// FRP HTTP 和 HTTPS 代理使用的子域名后缀。
    #[arg(long)]
    pub(super) frp_subdomain_host: Option<String>,
    /// 把 TCPMUX 的 CONNECT 请求转发给后端。
    #[arg(long)]
    pub(super) frp_tcpmux_passthrough: bool,
}

impl FrpArgs {
    pub(in crate::run) fn reserved_tcp_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        if self.frp_enabled {
            vec![("FRP 控制", Some(self.frp_control))]
        } else {
            Vec::new()
        }
    }

    pub(in crate::run) fn reserved_udp_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        if self.frp_enabled {
            vec![("FRP KCP", self.frp_kcp), ("FRP QUIC", self.frp_quic)]
        } else {
            Vec::new()
        }
    }

    pub(super) fn token(&self) -> Result<Option<Arc<str>>> {
        let Some(path) = &self.frp_auth_token_file else {
            return Ok(None);
        };
        let token = std::fs::read_to_string(path)
            .with_context(|| format!("读取 FRP token 文件 {}", path.display()))?;
        let token = token.trim();
        ensure!(!token.is_empty(), "FRP token 文件不能为空");
        Ok(Some(Arc::from(token)))
    }

    pub(super) fn heartbeat_timeout(&self, multiplexed: bool) -> Option<Duration> {
        let seconds = self
            .frp_heartbeat_timeout_secs
            .unwrap_or(if multiplexed { 0 } else { 90 });
        (seconds != 0).then(|| Duration::from_secs(seconds))
    }
}
