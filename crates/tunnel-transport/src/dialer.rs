//! 客户端入口的域名解析、源地址绑定和上行代理

mod environment;
mod proxy;

use anyhow::{Context, Result, anyhow, ensure};
use environment::ProxyPolicy;
use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
};
use serde::Deserialize;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{TcpSocket, TcpStream, lookup_host},
    time::timeout,
};

pub use proxy::UpstreamProxy;

const ADDRESS_LIMIT: usize = 32;
const TCP_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);

/// 静态拨号设置，仅用于原生服务端入口
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DialConfig {
    pub source_ip: Option<IpAddr>,
    pub dns_server: Option<SocketAddr>,
    pub upstream_proxy: Option<UpstreamProxy>,
    pub use_environment_proxy: bool,
}

impl DialConfig {
    pub fn validate(&self) -> Result<()> {
        self.validate_addresses()?;
        self.proxy_policy()?;
        Ok(())
    }

    fn proxy_policy(&self) -> Result<ProxyPolicy> {
        ProxyPolicy::read(self.upstream_proxy.as_ref(), self.use_environment_proxy)
    }

    fn validate_addresses(&self) -> Result<()> {
        if let Some(ip) = self.source_ip {
            ensure!(valid_ip(ip), "源 IP 必须是具体的单播地址");
        }
        if let Some(address) = self.dns_server {
            ensure!(
                valid_ip(address.ip()) && address.port() != 0,
                "DNS 服务器必须是单播地址和非零端口"
            );
        }
        Ok(())
    }

    /// 上行 TCP 代理与 UDP 工作中继组合时在配置阶段拒绝
    pub fn validate_relay(&self, endpoint: &str) -> Result<()> {
        self.proxy_policy()?.validate_relay(endpoint)
    }

    /// 按与控制连接相同的代理和 DNS 策略建立 TCP 连接。
    ///
    /// DDNS 公网探测和控制连接共享拨号边界。调用方仍负责在连接上执行
    /// TLS 证书校验，代理只转发 TCP 字节，不会改变目标主机名。
    pub async fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream> {
        Dialer::new(self)?.connect_tcp(host, port).await
    }

    /// 连接公网目标并固定使用本次解析结果，防止直连路径被 DNS 重绑定到内网。
    ///
    /// 通过显式上行代理时，目标解析发生在代理侧，安全边界由代理的出口 ACL
    /// 承担。直连路径会拒绝所有非公网地址，并在同一组地址上完成拨号。
    pub async fn connect_public_tcp(&self, host: &str, port: u16) -> Result<TcpStream> {
        let dialer = Dialer::new(self)?;
        if dialer.proxy.select(host, port).is_some() {
            return dialer.connect_tcp(host, port).await;
        }
        let addresses = dialer.resolve(host, port).await?;
        ensure!(
            addresses.iter().all(|address| is_public_ip(address.ip())),
            "公网探测目标解析到了非公网地址"
        );
        dialer.connect_resolved(addresses).await
    }
}

#[derive(Clone)]
pub(super) struct Dialer {
    source_ip: Option<IpAddr>,
    resolver: Option<TokioResolver>,
    proxy: ProxyPolicy,
}

impl Dialer {
    pub fn new(config: &DialConfig) -> Result<Self> {
        config.validate_addresses()?;
        let resolver = config
            .dns_server
            .map(|server| {
                let mut nameserver = NameServerConfig::udp_and_tcp(server.ip());
                for connection in &mut nameserver.connections {
                    connection.port = server.port();
                }
                let mut builder = TokioResolver::builder_with_config(
                    ResolverConfig::from_name_servers(vec![nameserver]),
                    TokioRuntimeProvider::default(),
                );
                let options = builder.options_mut();
                options.ip_strategy = match config.source_ip {
                    Some(IpAddr::V4(_)) => LookupIpStrategy::Ipv4Only,
                    Some(IpAddr::V6(_)) => LookupIpStrategy::Ipv6Only,
                    None => LookupIpStrategy::Ipv4AndIpv6,
                };
                options.use_hosts_file = ResolveHosts::Never;
                options.timeout = TCP_ATTEMPT_TIMEOUT;
                options.attempts = 1;
                builder.build().context("初始化配置的 DNS 解析器")
            })
            .transpose()?;
        Ok(Self {
            source_ip: config.source_ip,
            resolver,
            proxy: config.proxy_policy()?,
        })
    }

    pub fn validate_relay(&self, endpoint: &str) -> Result<()> {
        self.proxy.validate_relay(endpoint)
    }

    pub fn uses_upstream_proxy(&self) -> bool {
        self.proxy.is_configured()
    }

    pub fn uses_proxy_for(&self, host: &str, port: u16) -> bool {
        self.proxy.select(host, port).is_some()
    }

    /// IP 字面量不发起 DNS 查询。域名遵循显式 DNS 或系统 DNS 的一种来源
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let mut addresses = Vec::new();
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.add_address(&mut addresses, SocketAddr::new(ip, port));
        } else if let Some(resolver) = &self.resolver {
            let lookup = resolver
                .lookup_ip(host)
                .await
                .context("通过配置的 DNS 服务器解析")?;
            for ip in lookup.iter() {
                self.add_address(&mut addresses, SocketAddr::new(ip, port));
                if addresses.len() == ADDRESS_LIMIT {
                    break;
                }
            }
        } else {
            for address in lookup_host((host, port))
                .await
                .context("通过系统解析器解析")?
            {
                self.add_address(&mut addresses, address);
                if addresses.len() == ADDRESS_LIMIT {
                    break;
                }
            }
        }
        ensure!(
            !addresses.is_empty(),
            "入口 {host}:{port} 无可用地址（源 IP：{}）",
            self.source_ip
                .map_or_else(|| "自动".to_owned(), |ip| ip.to_string())
        );
        Ok(addresses)
    }

    fn add_address(&self, addresses: &mut Vec<SocketAddr>, address: SocketAddr) {
        if self
            .source_ip
            .is_none_or(|ip| ip.is_ipv4() == address.is_ipv4())
            && !addresses.contains(&address)
        {
            addresses.push(address);
        }
    }

    /// 未指定源地址时使用对端地址族的任意本地地址，由系统选择接口
    pub fn bind_address(&self, peer: SocketAddr) -> SocketAddr {
        let ip = self.source_ip.unwrap_or_else(|| {
            if peer.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            }
        });
        SocketAddr::new(ip, 0)
    }

    /// 代理先建立 TCP 隧道，调用方随后仍以原入口主机名握手
    pub async fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream> {
        let Some(proxy) = self.proxy.select(host, port) else {
            return self.connect_direct(host, port).await;
        };
        let mut tcp = self
            .connect_direct(proxy.host(), proxy.port())
            .await
            .context("连接上行代理")?;
        proxy.connect(&mut tcp, host, port).await?;
        Ok(tcp)
    }

    async fn connect_direct(&self, host: &str, port: u16) -> Result<TcpStream> {
        if self.source_ip.is_none() && self.resolver.is_none() {
            return TcpStream::connect((host, port)).await.context("连接服务器");
        }
        let addresses = self.resolve(host, port).await?;
        self.connect_resolved(addresses).await
    }

    async fn connect_resolved(&self, addresses: Vec<SocketAddr>) -> Result<TcpStream> {
        let mut last_error = anyhow!("入口无可用地址");
        for address in addresses {
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            if let Some(ip) = self.source_ip {
                socket
                    .bind(SocketAddr::new(ip, 0))
                    .with_context(|| format!("无法绑定源 IP {ip}"))?;
            }
            match timeout(TCP_ATTEMPT_TIMEOUT, socket.connect(address)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last_error = anyhow!(error).context(format!("连接 {address}")),
                Err(_) => last_error = anyhow!("连接 {address} 超时"),
            }
        }
        Err(last_error)
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, third, _] = ip.octets();
            !(first == 0
                || first == 10
                || first == 127
                || (first == 100 && (64..=127).contains(&second))
                || (first == 169 && second == 254)
                || (first == 172 && (16..=31).contains(&second))
                || (first == 192 && second == 0)
                || (first == 192 && second == 168)
                || (first == 192 && second == 88 && third == 99)
                || (first == 198 && (18..=19).contains(&second))
                || (first >= 224)
                || ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation())
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            let segments = ip.segments();
            let first = segments[0];
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && !ip.is_multicast()
                && !(first == 0x2001 && segments[1] == 0x0db8)
                && !(first == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000)
                && !(first == 0x2001 && segments[1] == 0x0020)
                && first != 0x3fff
        }
    }
}

fn valid_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_broadcast(),
            IpAddr::V6(ip) => ip.to_ipv4_mapped().is_none(),
        }
}
