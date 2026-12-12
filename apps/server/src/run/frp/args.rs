//! 将管理面保存的 FRP 设置转换为监听代次使用的参数。

use super::{auth::Authenticator, tcp::SharedPorts};
use crate::run::frp_transport::{TlsPolicy, build_tls_config};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, ops::RangeInclusive, time::Duration};
use tunnel_frp::WireProtocol;
use tunnel_management::compat_clients::{FrpSettings, FrpWireProtocol};
use tunnel_storage::normalize_public_host;

pub(in crate::run) struct FrpArgs {
    pub(in crate::run) frp_enabled: bool,
    pub(in crate::run) frp_control: SocketAddr,
    pub(in crate::run) frp_allow_port_groups: Vec<String>,
    pub(in crate::run) frp_allow_ports: Vec<RangeInclusive<u16>>,
    pub(super) legacy_tcp_listener: bool,
    pub(super) frp_kcp: Option<SocketAddr>,
    pub(super) frp_quic: Option<SocketAddr>,
    pub(super) frp_http: Option<SocketAddr>,
    pub(super) frp_https: Option<SocketAddr>,
    pub(super) frp_tcpmux: Option<SocketAddr>,
    pub(super) frp_subdomain_host: Option<String>,
    pub(super) frp_tcpmux_passthrough: bool,
    /// 未限定时，按控制连接首帧识别协议版本。
    pub(super) frp_wire_protocol: Option<WireProtocol>,
    pub(super) frp_auth_heartbeats: bool,
    pub(super) frp_auth_new_work_conns: bool,
    pub(super) frp_tcp_mux: bool,
    pub(super) frp_tls_force: bool,
    frp_heartbeat_timeout_secs: Option<u64>,
    pub(super) prepared: Option<Prepared>,
}

/// 在开启监听前加载并校验完成的凭据和复用方式。
pub(super) struct Prepared {
    pub(super) auth: Authenticator,
    pub(super) tls: TlsPolicy,
    pub(super) shared: SharedPorts,
}

impl TryFrom<&FrpSettings> for FrpArgs {
    type Error = anyhow::Error;

    /// 校验管理设置并准备代次所需参数，不打开监听套接字。
    fn try_from(settings: &FrpSettings) -> Result<Self> {
        let shared = SharedPorts::from_endpoints(
            settings.legacy_tcp_listener.then_some(settings.control),
            settings.http,
            settings.https,
            settings.tcpmux,
        )?;
        if let (Some(kcp), Some(quic)) = (settings.kcp, settings.quic) {
            ensure!(
                kcp.port() != quic.port(),
                "FRP KCP 和 QUIC 入口不能共用端口"
            );
        }
        let frp_allow_ports = settings.port_ranges()?;
        let frp_subdomain_host = settings
            .subdomain_host
            .as_deref()
            .map(normalize_public_host)
            .transpose()
            .context("FRP 子域名后缀无效")?;
        let auth = Authenticator::from_settings(settings)?;
        let cert = settings.tls_cert_pem.as_ref().map(|pem| pem.as_str());
        let key = settings.tls_key_pem.as_ref().map(|pem| pem.as_str());
        let trusted_ca = settings.tls_trusted_ca_pem.as_ref().map(|pem| pem.as_str());
        // 即使入口关闭，管理员保存的 TLS 材料也要通过校验。
        let tls = (settings.enabled || cert.is_some() || key.is_some() || trusted_ca.is_some())
            .then(|| build_tls_config(cert, key, trusted_ca, settings.managed_ca_pem.as_deref()))
            .transpose()?;
        let prepared = tls
            .filter(|_| settings.enabled)
            .map(|tls| Prepared { auth, tls, shared });
        Ok(Self {
            frp_enabled: settings.enabled,
            legacy_tcp_listener: settings.legacy_tcp_listener,
            frp_control: settings.control,
            frp_allow_port_groups: settings.allow_port_groups.clone(),
            frp_allow_ports,
            frp_kcp: settings.kcp,
            frp_quic: settings.quic,
            frp_http: settings.http,
            frp_https: settings.https,
            frp_tcpmux: settings.tcpmux,
            frp_subdomain_host,
            frp_tcpmux_passthrough: settings.tcpmux_passthrough,
            frp_wire_protocol: match settings.wire_protocol {
                FrpWireProtocol::Auto => None,
                FrpWireProtocol::V1 => Some(WireProtocol::V1),
                FrpWireProtocol::V2 => Some(WireProtocol::V2),
            },
            frp_auth_heartbeats: settings.auth_heartbeats,
            frp_auth_new_work_conns: settings.auth_new_work_conns,
            frp_tcp_mux: settings.tcp_mux,
            frp_tls_force: settings.tls_force || trusted_ca.is_some(),
            frp_heartbeat_timeout_secs: settings.heartbeat_timeout_secs,
            prepared,
        })
    }
}

impl FrpArgs {
    /// 同地址只绑定一个 KCP 套接字，旧的独立地址在迁移期间继续监听。
    pub(in crate::run) fn use_shared_kcp(&mut self, native: SocketAddr) {
        if self.frp_kcp == Some(native) {
            self.frp_kcp = None;
        }
    }

    /// 只预留 FRP 专用控制端口，FRP 业务端口仍由端口池管理。
    pub(in crate::run) fn reserved_tcp_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        if self.frp_enabled && self.legacy_tcp_listener {
            vec![("FRP 控制", Some(self.frp_control))]
        } else {
            Vec::new()
        }
    }

    /// 预留启用的 KCP 和 QUIC 控制端口。
    pub(in crate::run) fn reserved_udp_endpoints(&self) -> Vec<(&'static str, Option<SocketAddr>)> {
        if self.frp_enabled {
            vec![("FRP KCP", self.frp_kcp), ("FRP QUIC", self.frp_quic)]
        } else {
            Vec::new()
        }
    }

    /// 返回应用心跳超时。未配置时，直连为 90 秒，复用连接使用传输层保活。
    pub(super) fn heartbeat_timeout(&self, multiplexed: bool) -> Option<Duration> {
        let seconds = self
            .frp_heartbeat_timeout_secs
            .unwrap_or(if multiplexed { 0 } else { 90 });
        (seconds != 0).then(|| Duration::from_secs(seconds))
    }
}
