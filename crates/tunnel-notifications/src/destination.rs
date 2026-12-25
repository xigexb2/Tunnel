//! 出站策略同时校验名称、端口和实际连接地址

use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    env, fs,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{TlsConnector, client::TlsStream};
use url::Host;

/// 通知渠道共用的出站 TLS 信任根、私网批准表及本地测试端点
pub(super) struct Destination {
    tls: TlsConnector,
    private_addresses: HashMap<String, Vec<IpAddr>>,
    local_http: Option<SocketAddr>,
}

impl Destination {
    pub(super) fn load() -> Result<Self> {
        let mut roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = env::var_os("TUNNEL_NOTIFICATION_CA_FILE") {
            let file = fs::File::open(path).context("无法读取通知信任根")?;
            let mut certs = rustls_pemfile::certs(&mut BufReader::new(file))
                .collect::<std::io::Result<Vec<_>>>()?;
            ensure!(!certs.is_empty() && certs.len() <= 32, "通知信任根数量超限");
            for cert in certs.drain(..) {
                roots.add(cert)?;
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut private_addresses: HashMap<String, Vec<IpAddr>> = HashMap::new();
        if let Ok(setting) = env::var("TUNNEL_NOTIFICATION_PRIVATE_HOSTS") {
            ensure!(setting.len() <= 4096, "通知私网目标配置超限");
            for item in setting.split(';').filter(|item| !item.is_empty()) {
                let (host, address) = item.split_once('=').context("通知私网目标须为域名=IP")?;
                let address = address.parse::<IpAddr>().context("通知私网目标 IP 无效")?;
                let normalized = server_name(host)?;
                ensure!(normalized == host, "通知私网目标域名须使用规范形式");
                ensure!(!hard_denied(address), "通知私网目标 IP 不可批准");
                private_addresses
                    .entry(normalized)
                    .or_default()
                    .push(address);
            }
        }
        let local_http = local_http_endpoint()?;
        Ok(Self {
            tls: TlsConnector::from(Arc::new(tls)),
            private_addresses,
            local_http,
        })
    }

    /// 解析并校验全部候选地址，只向已校验的具体地址建立连接
    pub(super) async fn tcp(
        &self,
        host: &str,
        port: u16,
        clear_http: bool,
    ) -> Result<TcpStream, ConnectError> {
        let mut addresses = Vec::new();
        for address in tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| ConnectError::Network)?
        {
            let allowed = if clear_http {
                self.local_http == Some(address)
            } else {
                !hard_denied(address.ip())
                    && (public_address(address.ip())
                        || self
                            .private_addresses
                            .get(host)
                            .is_some_and(|items| items.contains(&address.ip())))
            };
            if !allowed || addresses.len() == 16 {
                return Err(ConnectError::Policy);
            }
            addresses.push(address);
        }
        if addresses.is_empty() {
            return Err(ConnectError::Network);
        }
        // 直接使用已检查的地址连接，避免再次解析时出现不同结果
        for address in addresses {
            if let Ok(Ok(socket)) =
                timeout(Duration::from_secs(2), TcpStream::connect(address)).await
            {
                let _ = socket.set_nodelay(true);
                return Ok(socket);
            }
        }
        Err(ConnectError::Network)
    }

    /// 在已校验的连接上按原始服务名验证证书，继续使用同一 TCP 套接字
    pub(super) async fn secure(
        &self,
        host: &str,
        stream: TcpStream,
    ) -> Result<TlsStream<TcpStream>, ConnectError> {
        let hostname = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| ConnectError::Policy)?;
        self.tls.connect(hostname, stream).await.map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                ConnectError::Tls
            } else {
                ConnectError::Network
            }
        })
    }
}

/// 仅保留可用于投递决策的分类，避免将底层端点信息写入通知历史
pub(super) enum ConnectError {
    Network,
    Policy,
    Tls,
}

impl ConnectError {
    pub(super) fn delivery(self) -> super::SendResult {
        match self {
            Self::Network => super::SendResult::Retry("connect_failed", None),
            Self::Policy => super::SendResult::Failed("destination_denied"),
            Self::Tls => super::SendResult::Failed("tls_failed"),
        }
    }
}

pub(super) fn server_name(input: &str) -> Result<String> {
    ensure!(
        !input.is_empty()
            && input.len() <= 253
            && !input.ends_with('.')
            && !input.chars().any(char::is_control),
        "通知服务器名无效"
    );
    if let Ok(address) = input.parse::<IpAddr>() {
        return Ok(address.to_string());
    }
    match Host::parse(input).map_err(|_| anyhow::anyhow!("通知服务器名无效"))? {
        Host::Domain(domain) => {
            ensure!(
                domain.split('.').all(|part| {
                    !part.is_empty()
                        && part.len() <= 63
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                }),
                "通知服务器名无效"
            );
            Ok(domain)
        }
        Host::Ipv4(address) => Ok(address.to_string()),
        Host::Ipv6(address) => Ok(address.to_string()),
    }
}

pub(super) fn local_http_endpoint() -> Result<Option<SocketAddr>> {
    env::var_os("TUNNEL_NOTIFICATION_DEV_HTTP")
        .map(|setting| {
            let endpoint = setting
                .to_str()
                .context("通知回环测试地址无效")?
                .parse::<SocketAddr>()
                .context("通知回环测试地址无效")?;
            ensure!(
                endpoint.ip().is_loopback() && endpoint.port() != 0,
                "通知回环测试地址无效"
            );
            Ok(endpoint)
        })
        .transpose()
}

fn hard_denied(address: IpAddr) -> bool {
    // 云平台内部端点也不能作为通知出站目标，显式私网批准不能覆盖
    match address {
        IpAddr::V4(ip) => {
            ip.is_unspecified()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip == Ipv4Addr::new(100, 100, 100, 200)
                || ip == Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.to_ipv4_mapped().is_some()
                || ip.segments()[0] == 0x0064
                || ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || ip == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && matches!(c, 0 | 2))
                && !(a == 192 && b == 88 && c == 99)
                && !(a == 198 && matches!(b, 18 | 19))
        }
        IpAddr::V6(ip) => {
            let [first, second, ..] = ip.segments();
            first & 0xe000 == 0x2000
                && first != 0x2002
                && !(first == 0x2001 && (second < 0x0200 || second == 0x0db8))
                && !(first == 0x3fff && second & 0xf000 == 0)
        }
    }
}
