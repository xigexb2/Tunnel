//! 启动访问、设备控制和工作中继入口。

use anyhow::{Context, Result, ensure};

mod admin_web;
mod classify;
mod control;
pub(super) use control::ControlRoutes;
mod shared;
pub(super) use admin_web::{DirectAdminHttp3, ManagementListeners};
pub(super) use shared::DeviceWebArgs;
use std::{
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::Arc,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
};
use tunnel_gateway as gateway;
use tunnel_session as state;
use tunnel_transport::TransportTokenGate;

/// 所有已绑定的业务和设备控制入口，随活动代次拥有和回收
pub(super) struct IngressListeners {
    visitor: TcpListener,
    control: TcpListener,
    relay: TcpListener,
    device_web: Option<(TcpListener, gateway::WebHost)>,
}

impl IngressListeners {
    /// 校验并绑定配置的入口，失败时回收本轮已打开的套接字
    pub(super) async fn bind(
        visitor: SocketAddr,
        control: SocketAddr,
        relay: SocketAddr,
        shared: DeviceWebArgs,
    ) -> Result<Self> {
        let visitor = TcpListener::bind(visitor).await.context("绑定业务入口")?;
        let control = TcpListener::bind(control).await.context("绑定控制入口")?;
        let relay = TcpListener::bind(relay).await.context("绑定中继入口")?;
        let device_web = shared.bind().await?;
        Ok(Self {
            visitor,
            control,
            relay,
            device_web,
        })
    }

    /// 返回设备访问入口实际绑定的本地地址
    pub(super) fn visitor_addr(&self) -> Result<SocketAddr> {
        Ok(self.visitor.local_addr()?)
    }

    /// 记录当前网关代次对外提供的各监听端点
    pub(super) fn report(&self, admin: SocketAddr) -> Result<()> {
        tracing::info!(
            gateway = %self.visitor_addr()?,
            control = %self.control.local_addr()?,
            relay = %self.relay.local_addr()?,
            %admin,
            "服务已启动"
        );
        Ok(())
    }

    /// 接管已绑定的监听和 TLS 更新订阅，直到入口失败或本代次被取消
    pub(super) async fn run(
        self,
        state: Arc<state::State>,
        tls: watch::Receiver<gateway::Tls>,
        p2p: Arc<gateway::P2pIngress>,
        token: TransportTokenGate,
        hooks: gateway::ServerHooks,
        routes: ControlRoutes,
    ) -> Result<()> {
        use gateway::Role;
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
        let (control, dispatch) = routes.split(self.control);
        tokio::try_join!(
            dispatch,
            shared,
            gateway::run_with_hooks(
                control,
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

fn dedicated_ports(endpoints: &[(&str, Option<SocketAddr>)]) -> Result<Vec<u16>> {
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

/// 收集应保留的静态监听端点，供业务配置校验
pub(super) fn reserved_ports(
    tcp: &[(&str, Option<SocketAddr>)],
    udp: &[(&str, Option<SocketAddr>)],
) -> Result<Vec<u16>> {
    let mut ports = dedicated_ports(tcp)?;
    ports.extend(dedicated_ports(udp)?);
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// 解析与监听地址同族的探测端点，解析失败时保留工作中继回退
pub(super) async fn bind_probe(
    gateway_listener: SocketAddr,
    dedicated: Option<SocketAddr>,
    host: &str,
    issuer: Arc<tunnel_pki::Issuer>,
) -> Result<(Arc<gateway::P2pIngress>, Option<UdpSocket>)> {
    let listener = dedicated.unwrap_or(gateway_listener);
    let address = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::lookup_host((host.trim_matches(['[', ']']), listener.port())),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .and_then(|mut addresses| {
        addresses.find(|address| {
            address.is_ipv4() == listener.is_ipv4()
                && !address.ip().is_unspecified()
                && !address.ip().is_multicast()
        })
    });
    let Some(address) = address else {
        tracing::warn!(%host, %listener, "网关主机没有可用于 XTCP 探测的地址，将使用工作中继");
        return gateway::P2pIngress::bind_managed(None, None, issuer).await;
    };
    if dedicated.is_some() {
        return gateway::P2pIngress::bind_managed(dedicated, Some(address), issuer).await;
    }
    Ok((
        gateway::P2pIngress::shared_managed(listener, Some(address), issuer).await?,
        None,
    ))
}

/// 汇总原生入口与公开地址，供管理查询和运行状态使用
pub(super) fn native_ingress(
    address: IpAddr,
    reserved: &[u16],
    max_ports_per_provider: Option<usize>,
    hooks: gateway::ServerHooks,
    proxies: gateway::TrustedProxyPeers,
) -> Arc<gateway::NativeIngress> {
    let config = gateway::NativeConfig {
        ip: address,
        ports: native_port_ranges(reserved),
        max_ports_per_provider: max_ports_per_provider.unwrap_or(0),
    };
    Arc::new(
        gateway::NativeIngress::new(Some(config))
            .with_server_hooks(hooks)
            .with_trusted_proxies(proxies),
    )
}

fn native_port_ranges(reserved: &[u16]) -> Vec<RangeInclusive<u16>> {
    // 按已排序的专用端口切分区间，避免在启动时展开整张端口表。
    let mut allowed = Vec::with_capacity(reserved.len() + 1);
    let mut start = 1_u32;
    for &port in reserved {
        let port = u32::from(port);
        if start < port {
            allowed.push(start as u16..=(port - 1) as u16);
        }
        start = port + 1;
    }
    if start <= u32::from(u16::MAX) {
        allowed.push(start as u16..=u16::MAX);
    }
    allowed
}
