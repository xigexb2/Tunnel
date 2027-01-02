//! WebSocket 路径目标的持久化配置。

use super::{MAX_PUBLIC_BACKENDS, PublicKind, PublicRouteConfig};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::SocketAddr};

/// 公网 WebSocket 入口可分流到的业务协议
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicSocketProtocol {
    Tcp,
    Udp,
}

/// 绑定 WebSocket 路径或子协议的业务目标
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicSocketTarget {
    pub provider: String,
    pub target: String,
    pub protocol: PublicSocketProtocol,
}

impl PublicRouteConfig {
    /// 为指定 WebSocket 分流协议取得路由路径
    pub fn socket_path(
        label: String,
        host: String,
        kind: PublicKind,
        port: u16,
        path: String,
        targets: Vec<PublicSocketTarget>,
        enabled: bool,
    ) -> Result<Self> {
        ensure!(kind.is_socket(), "路径入口协议必须为 WS 或 WSS");
        let primary = targets.first().context("请至少配置一个业务目标")?;
        let mut config = Self {
            label,
            host,
            kind,
            provider: primary.provider.clone(),
            target: primary.target.clone(),
            port: Some(port),
            listen_port: None,
            ingress_endpoints: Vec::new(),
            endpoint_protocol: None,
            ingress_endpoint: None,
            web_tls: false,
            web_http3: false,
            web_proxy: None,
            targets,
            enabled,
            waf_enabled: None,
            path,
            username: None,
            route_user: None,
            registered_hook_headers: Default::default(),
            request_header_rules: Vec::new(),
            response_header_rules: Vec::new(),
            force_https: false,
            connect_passthrough: false,
            proxy_protocol: None,
            relay_protocol: None,
            relay_compression: None,
            health_check: None,
            backends: Vec::new(),
            ingress_id: None,
        };
        config.normalize()?;
        Ok(config)
    }

    /// 校验 WebSocket 入口的路径、协议和提供端目标组合
    pub(super) fn normalize_socket(&mut self) -> Result<()> {
        ensure!(
            self.port.is_some_and(|port| port != 0) && !self.host.starts_with("*."),
            "WebSocket 路径需要精确域名和有效的入口端口"
        );
        ensure!(
            (1..=MAX_PUBLIC_BACKENDS).contains(&self.targets.len()),
            "每条 WebSocket 路径需要 1–8 个目标"
        );
        ensure!(
            self.backends.is_empty() && self.proxy_protocol.is_none() && self.route_user.is_none(),
            "WebSocket 路径使用独立目标列表，且不接受 PROXY 协议和用户名分流"
        );
        let mut seen = HashSet::with_capacity(self.targets.len());
        for member in &mut self.targets {
            let provider = crate::mappings::provider::normalize(&mut member.provider)?;
            tunnel_protocol::validate_target_endpoint(&member.target)?;
            member.target = if let Ok(address) = member.target.parse::<SocketAddr>() {
                address.to_string()
            } else {
                let (host, port) = member.target.rsplit_once(':').context("目标缺少端口")?;
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                let port = port.parse::<u16>()?;
                format!("{host}:{port}")
            };
            ensure!(
                seen.insert((provider, member.target.clone(), member.protocol)),
                "WebSocket 路径的目标重复"
            );
        }
        let primary = &self.targets[0];
        self.provider.clone_from(&primary.provider);
        self.target.clone_from(&primary.target);
        Ok(())
    }
}
