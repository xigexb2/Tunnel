//! 结合当前设备代次、入口租约和业务数据查询运行状态。

use super::{DevicePresence, P2pPath, RouteMetrics, State};

impl State {
    /// 读取同一账号的一条映射，避免诊断请求扫描其他映射。
    pub async fn route_metric(&self, owner: &str, path: &str) -> Option<RouteMetrics> {
        Some(self.routes.lock().await.get(owner)?.get(path)?.metrics())
    }

    /// 返回最近一次完成的直连或回落状态。没有观测时不推断恢复。
    pub async fn p2p_fallback_health(&self, owner: &str, path: &str) -> Option<bool> {
        let routes = self.routes.lock().await;
        let traffic = &routes.get(owner)?.get(path)?.traffic;
        traffic
            .p2p
            .last_path()
            .map(|path| matches!(path, P2pPath::Relay))
    }

    /// 将数据库中的 Endpoint 登记信息叠加当前认证控制连接和入口租约。
    /// 存储层只负责登记数据，运行态状态由会话层统一提供，避免管理台把
    /// 在线 Endpoint 永远显示为离线。
    pub async fn endpoint_runtime_nodes(
        &self,
        mut nodes: Vec<tunnel_storage::EndpointNode>,
    ) -> Vec<tunnel_storage::EndpointNode> {
        let controls = self.controls.lock().await;
        let runtime = nodes
            .iter()
            .filter_map(|node| {
                let control = controls.get(&node.id)?;
                let endpoint = control
                    .profile
                    .as_deref()
                    .is_some_and(tunnel_protocol::device_profile::DeviceProfile::is_endpoint);
                endpoint.then_some((
                    node.id.clone(),
                    (
                        control.snapshots.is_some(),
                        control.p2p,
                        control.proxy_protocol,
                        control.udp_session,
                    ),
                ))
            })
            .collect::<std::collections::HashMap<_, _>>();
        drop(controls);
        for node in &mut nodes {
            let Some((config_snapshot, p2p, proxy_protocol, udp_session)) =
                runtime.get(&node.id).copied()
            else {
                continue;
            };
            if !node.enabled
                || !matches!(
                    self.device_presence(&node.id).await,
                    DevicePresence::Connected(_)
                )
            {
                continue;
            }
            node.status = "online";
            let statuses = self.endpoint_port_status.snapshot(&node.id).await;
            node.active_listeners = statuses
                .values()
                .filter(|usage| matches!(usage, tunnel_protocol::endpoint_port_status::Usage::Used))
                .count() as u32;
            node.active_connections = self.active_links.count_endpoint(&node.id) as u32;
            node.capabilities = [
                (config_snapshot, "config_snapshot"),
                (p2p, "p2p"),
                (proxy_protocol, "proxy_protocol"),
                (udp_session, "udp_session"),
            ]
            .into_iter()
            .filter_map(|(enabled, name)| enabled.then_some(name.to_owned()))
            .collect();
        }
        nodes
    }
}
