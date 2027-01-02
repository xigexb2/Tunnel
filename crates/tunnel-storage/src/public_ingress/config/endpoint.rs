//! 端点的访问协议、目标和监听器约束。

use super::{PublicKind, PublicRouteConfig, WebOrigin};
use crate::WebProxyError;
use anyhow::{Result, ensure};
use tunnel_protocol::{endpoint_ingress::Kind, endpoint_port_status::Protocol};

impl PublicRouteConfig {
    /// 端口分配、重启校验与管理台使用相同的底层传输组合。
    pub fn listener_protocols(&self) -> &'static [Protocol] {
        match self.endpoint_protocol {
            Some(Kind::Udp | Kind::Quic) => &[Protocol::Udp],
            _ if self.web_http3 => &[Protocol::Tcp, Protocol::Udp],
            _ => &[Protocol::Tcp],
        }
    }

    /// 业务配置中不能接受端点无法执行的认证、目标或改写规则。
    pub fn validate_endpoint(&self) -> Result<()> {
        if self.ingress_endpoints.is_empty() {
            ensure!(
                self.endpoint_protocol.is_none(),
                WebProxyError("选择端点后才能配置端点监听协议")
            );
            return Ok(());
        }
        ensure!(
            self.provider != crate::SERVER_PROVIDER && self.backends.is_empty(),
            WebProxyError("端点入口需要单一的目标客户端")
        );
        ensure!(
            self.username.is_none()
                && self.route_user.is_none()
                && self.request_header_rules.is_empty()
                && self.response_header_rules.is_empty()
                && self.registered_hook_headers.is_empty()
                && self.web_proxy.is_none()
                && !self.force_https
                && !self.connect_passthrough
                && self.proxy_protocol.is_none()
                && self.health_check.is_none(),
            WebProxyError("端点入口暂不支持用户认证、头改写、代理高级选项和健康检查")
        );
        match (self.kind, self.endpoint_protocol) {
            (PublicKind::Tcpmux, Some(Kind::Tcp | Kind::Tls | Kind::Quic | Kind::Udp)) => {}
            (PublicKind::Http, None) => {
                let origin = WebOrigin::parse(&self.target)?;
                ensure!(
                    !origin.tls && !origin.websocket && origin.path.is_none(),
                    WebProxyError("端点反向代理目标请填写主机和端口，或不含路径的 HTTP 地址")
                );
            }
            _ => anyhow::bail!(WebProxyError(
                "端点入口请选择 Web 反向代理或明确的 TCP、TLS、UDP、QUIC 监听协议"
            )),
        }
        Ok(())
    }
}
