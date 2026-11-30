//! 启动独立的访问、设备控制、中继和注册连接入口

use anyhow::{Context, Result, ensure};

mod shared;
pub(super) use shared::DeviceWebArgs;
use std::{
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::Arc,
};
use tokio::{net::TcpListener, sync::watch};
use tunnel_gateway as gateway;
use tunnel_session as state;
use tunnel_transport::TransportTokenGate;

pub(super) struct IngressListeners {
    visitor: TcpListener,
    control: TcpListener,
    relay: TcpListener,
    enrollment: Option<TcpListener>,
    device_web: Option<(TcpListener, gateway::WebHost)>,
}

impl IngressListeners {
    pub(super) async fn bind(
        visitor: SocketAddr,
        control: SocketAddr,
        relay: SocketAddr,
        enrollment: Option<SocketAddr>,
        shared: DeviceWebArgs,
    ) -> Result<Self> {
        let visitor = TcpListener::bind(visitor).await.context("绑定业务入口")?;
        let control = TcpListener::bind(control).await.context("绑定控制入口")?;
        let relay = TcpListener::bind(relay).await.context("绑定中继入口")?;
        let enrollment = match enrollment {
            Some(address) => Some(TcpListener::bind(address).await.context("绑定注册入口")?),
            None => None,
        };
        let device_web = shared.bind().await?;
        Ok(Self {
            visitor,
            control,
            relay,
            enrollment,
            device_web,
        })
    }

    pub(super) fn report(&self, admin: SocketAddr) -> Result<()> {
        if let Some(enrollment) = &self.enrollment {
            tracing::info!(enroll = %enrollment.local_addr()?, "注册入口已启动");
        }
        tracing::info!(
            gateway = %self.visitor.local_addr()?,
            control = %self.control.local_addr()?,
            relay = %self.relay.local_addr()?,
            %admin,
            "服务已启动"
        );
        Ok(())
    }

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
        let shared = async {
            match self.device_web {
                Some((listener, host)) => {
                    gateway::run_with_hooks(
                        listener,
                        state.clone(),
                        tls.clone(),
                        Role::SharedWeb(host),
                        p2p.clone(),
                        token.clone(),
                        hooks.clone(),
                    )
                    .await
                }
                None => std::future::pending().await,
            }
        };
        tokio::try_join!(
            registration,
            shared,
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
                p2p.clone(),
                token.clone(),
                hooks.clone(),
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

pub(super) fn reserve_http3_port(
    ports: &mut Vec<u16>,
    http3: Option<SocketAddr>,
    udp: [Option<SocketAddr>; 3],
) -> Result<()> {
    let Some(http3) = http3 else {
        return Ok(());
    };
    let port = http3.port();
    ensure!(port != 0, "HTTP/3 入口必须配置固定的非零端口");
    ensure!(
        udp.into_iter()
            .flatten()
            .all(|address| address.port() != port),
        "HTTP/3 入口端口与其他专用 UDP 入口冲突"
    );
    if let Err(index) = ports.binary_search(&port) {
        ports.insert(index, port);
    }
    Ok(())
}

pub(super) fn parse_native_ports(value: &str) -> Result<RangeInclusive<u16>> {
    let (first, last) = value.split_once('-').unwrap_or((value, value));
    let first: u16 = first.parse().context("起始端口无效")?;
    let last: u16 = last.parse().context("结束端口无效")?;
    ensure!(first > 0 && first <= last, "端口范围必须位于 1-65535");
    Ok(first..=last)
}

pub(super) fn native_ingress(
    address: Option<IpAddr>,
    ports: Vec<RangeInclusive<u16>>,
    reserved: &[u16],
    max_ports_per_provider: Option<usize>,
    hooks: gateway::ServerHooks,
    proxies: gateway::TrustedProxyPeers,
) -> Arc<gateway::NativeIngress> {
    let config = address.map(|ip| gateway::NativeConfig {
        ip,
        ports: native_port_ranges(ports, reserved),
        max_ports_per_provider: max_ports_per_provider.unwrap_or(0),
    });
    Arc::new(
        gateway::NativeIngress::new(config)
            .with_server_hooks(hooks)
            .with_trusted_proxies(proxies),
    )
}

fn native_port_ranges(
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
