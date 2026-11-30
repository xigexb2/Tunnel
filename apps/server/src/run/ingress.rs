//! 启动独立的访问、设备控制、中继和注册连接入口

use anyhow::{Result, ensure};
use std::{net::SocketAddr, ops::RangeInclusive, sync::Arc};
use tokio::{net::TcpListener, sync::watch};
use tunnel_gateway as gateway;
use tunnel_session as state;
use tunnel_transport::TransportTokenGate;

pub(super) struct IngressListeners {
    pub(super) visitor: TcpListener,
    pub(super) control: TcpListener,
    pub(super) relay: TcpListener,
    pub(super) enrollment: Option<TcpListener>,
}

impl IngressListeners {
    pub(super) async fn run(
        self,
        state: Arc<state::State>,
        tls: watch::Receiver<gateway::Tls>,
        p2p: Arc<gateway::P2pIngress>,
        token: TransportTokenGate,
        hooks: gateway::ServerHooks,
    ) -> Result<()> {
        use gateway::Role;
        let registration = async {
            match self.enrollment {
                Some(listener) => {
                    gateway::run(
                        listener,
                        state.clone(),
                        tls.clone(),
                        Role::Enroll,
                        token.clone(),
                    )
                    .await
                }
                None => std::future::pending().await,
            }
        };
        tokio::try_join!(
            registration,
            gateway::run_with_hooks(
                self.control,
                state.clone(),
                tls.clone(),
                Role::Control,
                p2p.clone(),
                token.clone(),
                hooks.clone(),
            ),
            gateway::run_with_hooks(
                self.relay,
                state.clone(),
                tls.clone(),
                Role::Relay,
                p2p.clone(),
                token.clone(),
                hooks.clone(),
            ),
            gateway::run_with_hooks(
                self.visitor,
                state.clone(),
                tls.clone(),
                Role::Visit,
                p2p,
                token.clone(),
                hooks,
            ),
        )
        .map(|_| ())
    }
}

pub(super) fn dedicated_ports(endpoints: &[(&str, Option<SocketAddr>)]) -> Result<Vec<u16>> {
    let mut reserved = std::collections::BTreeMap::new();
    for (name, address) in endpoints
        .iter()
        .filter_map(|(name, address)| address.map(|address| (name, address)))
    {
        ensure!(address.port() > 0, "{name}入口必须配置固定的非零端口");
        if let Some(first) = reserved.insert(address.port(), name) {
            anyhow::bail!("{first}入口与{name}入口不能共用端口 {}", address.port());
        }
    }
    Ok(reserved.into_keys().collect())
}

pub(super) fn native_port_ranges(
    mut configured: Vec<RangeInclusive<u16>>,
    reserved: &[u16],
) -> Vec<RangeInclusive<u16>> {
    if configured.is_empty() {
        configured.push(1024..=u16::MAX);
    }
    // 从原生端口白名单移除全部专用入口，避免后续映射占用其他角色的端口。
    let mut allowed = Vec::new();
    for range in configured {
        let mut start = u32::from(*range.start());
        let end = u32::from(*range.end());
        for port in reserved.iter().copied().filter(|port| range.contains(port)) {
            let port = u32::from(port);
            if start < port {
                allowed.push(start as u16..=(port - 1) as u16);
            }
            start = port + 1;
        }
        if start <= end {
            allowed.push(start as u16..=end as u16);
        }
    }
    allowed
}
