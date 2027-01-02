//! Endpoint 公网入口配置接收器。

use anyhow::{Context, Result, ensure};
use rustls::{ServerConfig, version::TLS13};
use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    Request,
    endpoint_ingress::{self, Applied, AppliedStatus, Config, Kind, Route},
};
use tunnel_transport as wire;

const MAX_CONNECTIONS: usize = 4096;

pub(crate) async fn run(
    mut configs: mpsc::Receiver<Config>,
    applied: mpsc::Sender<Applied>,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<()> {
    let mut manager = Manager::new(gateway_endpoint, identity);
    loop {
        let expiration = manager.expiration();
        let config = tokio::select! {
            config = configs.recv() => config,
            _ = async {
                if let Some(deadline) = expiration { tokio::time::sleep_until(deadline).await; }
            }, if expiration.is_some() => {
                if let Some((grant, revision)) = manager.expire().await {
                    let _ = applied.send(Applied { grant, revision, status: AppliedStatus::Rejected, reason: Some("lease_expired".into()) }).await;
                }
                continue;
            }
        };
        let Some(config) = config else { break };
        let result = manager.apply(config.clone()).await;
        let (status, reason) = match result {
            Ok(()) => (AppliedStatus::Applied, None),
            Err(error) => {
                tracing::warn!(grant = %config.grant, revision = %config.revision, %error, "Endpoint 入口配置未应用");
                (classify(&error), Some(reason_code(&error)))
            }
        };
        if applied
            .send(Applied {
                grant: config.grant,
                revision: config.revision,
                status,
                reason,
            })
            .await
            .is_err()
        {
            break;
        }
    }
    manager.stop().await;
    Ok(())
}

struct Manager {
    generation: u64,
    listeners: HashMap<uuid::Uuid, ListenerHandle>,
    lease: Option<(tokio::time::Instant, uuid::Uuid, String)>,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
}

impl Manager {
    fn new(gateway_endpoint: String, identity: watch::Receiver<Arc<ActiveIdentity>>) -> Self {
        Self {
            generation: 0,
            listeners: HashMap::new(),
            lease: None,
            gateway_endpoint,
            identity,
        }
    }

    async fn apply(&mut self, config: Config) -> Result<()> {
        config.validate().context("校验 Endpoint 入口配置")?;
        ensure!(
            config.routes.len() <= MAX_CONNECTIONS,
            "Endpoint 入口连接预算超限"
        );
        // 服务端尚未把 Endpoint 登记、授权租约和入口快照接成闭环时，禁止伪成功。
        ensure!(config.routes.is_empty(), "Endpoint 公网入口数据面尚未启用");
        let grant = config.grant;
        let revision = config.revision.clone();
        let mut candidate = HashMap::with_capacity(config.routes.len());
        for route in config.routes {
            ensure!(
                matches!(
                    route.kind,
                    Kind::Tcp | Kind::Tls | Kind::Http | Kind::Https | Kind::Ws | Kind::Wss
                ),
                "Endpoint 当前仅支持 TCP、TLS、HTTP、HTTPS、WS 和 WSS 入口"
            );
            let handle = ListenerHandle::bind(
                route,
                grant,
                self.gateway_endpoint.clone(),
                self.identity.clone(),
            )
            .await?;
            ensure!(
                candidate.insert(handle.id, handle).is_none(),
                "Endpoint 入口编号重复"
            );
        }
        self.generation = self.generation.wrapping_add(1);
        let previous = std::mem::replace(&mut self.listeners, candidate);
        for listener in previous.into_values() {
            listener.stop().await;
        }
        self.lease = Some((
            tokio::time::Instant::now() + Duration::from_secs(u64::from(config.lease_seconds)),
            grant,
            revision,
        ));
        tracing::info!(generation = self.generation, "Endpoint 入口监听已原子替换");
        Ok(())
    }

    fn expiration(&self) -> Option<tokio::time::Instant> {
        self.lease.as_ref().map(|lease| lease.0)
    }

    async fn expire(&mut self) -> Option<(uuid::Uuid, String)> {
        let (_, grant, revision) = self.lease.take()?;
        for listener in std::mem::take(&mut self.listeners).into_values() {
            listener.stop().await;
        }
        tracing::info!(%grant, %revision, "Endpoint 入口租约已过期并撤销监听");
        Some((grant, revision))
    }

    async fn stop(&mut self) {
        self.lease = None;
        for listener in std::mem::take(&mut self.listeners).into_values() {
            listener.stop().await;
        }
    }
}

struct ListenerHandle {
    id: uuid::Uuid,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl ListenerHandle {
    async fn bind(
        route: Route,
        grant: uuid::Uuid,
        gateway_endpoint: String,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(route.listen)
            .await
            .with_context(|| format!("绑定 Endpoint 入口 {}", route.listen))?;
        let tls = match route.kind {
            Kind::Tls | Kind::Https | Kind::Wss => Some(build_tls(route.security.as_ref())?),
            Kind::Tcp | Kind::Http | Kind::Ws => None,
            _ => anyhow::bail!("Endpoint 当前尚未启用该入口协议"),
        };
        let rules = route
            .security
            .as_ref()
            .map(|security| security.security_rules.clone())
            .unwrap_or_default();
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let id = route.id;
        let task = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { break };
                        if !allowed_source(peer.ip(), &rules) || jobs.len() >= MAX_CONNECTIONS { continue; }
                        let route = route.clone(); let tls = tls.clone(); let endpoint = gateway_endpoint.clone(); let id = identity.clone();
                        jobs.spawn(async move {
                            if let Err(error) = serve_connection(stream, tls, route, grant, endpoint, id).await {
                                tracing::debug!(%peer, %error, "Endpoint 入口连接结束");
                            }
                        });
                    }
                    Some(_) = jobs.join_next() => {}
                }
            }
            jobs.abort_all();
            while jobs.join_next().await.is_some() {}
        });
        Ok(Self {
            id,
            stop: Some(stop),
            task: Some(task),
        })
    }

    async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        // 原子替换过程中任一监听绑定失败时，候选句柄会提前析构。
        // 必须同时停止监听任务，避免遗留端口、任务和连接预算。
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

fn build_tls(security: Option<&endpoint_ingress::RouteSecurity>) -> Result<TlsAcceptor> {
    let security = security.context("TLS 入口缺少安全材料")?;
    let cert = security
        .certificate_pem
        .as_deref()
        .context("TLS 入口缺少证书")?;
    let key = security
        .private_key_pem
        .as_deref()
        .context("TLS 入口缺少私钥")?;
    let mut certs = Vec::new();
    for item in rustls_pemfile::read_all(&mut cert.as_bytes()) {
        let rustls_pemfile::Item::X509Certificate(cert) = item.context("解析 Endpoint 证书")?
        else {
            anyhow::bail!("证书材料只能包含 X509 证书");
        };
        certs.push(cert);
    }
    ensure!(!certs.is_empty(), "Endpoint 证书链为空");
    let key = rustls_pemfile::private_key(&mut key.as_bytes())
        .context("解析 Endpoint 私钥")?
        .context("Endpoint 私钥为空")?;
    let mut config = ServerConfig::builder_with_provider(tunnel_pki::pqc_provider())
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Endpoint 证书与私钥不匹配")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn serve_connection(
    stream: TcpStream,
    tls: Option<TlsAcceptor>,
    route: Route,
    grant: uuid::Uuid,
    endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<()> {
    stream.set_nodelay(true).ok();
    let incoming: Box<dyn AsyncReadWrite> = match tls {
        Some(acceptor) => Box::new(
            acceptor
                .accept(stream)
                .await
                .context("Endpoint TLS 握手失败")?,
        ),
        None => Box::new(stream),
    };
    let id = identity.borrow().clone();
    let request = Request::VisitManaged {
        grant,
        kind: tunnel_protocol::managed_visitors::Kind::Tcp,
    };
    let mut socket = timeout(
        Duration::from_secs(5),
        wire::connect_visitor(&endpoint, &route.target_path, &id.tls, false, &request),
    )
    .await
    .context("连接服务端访问通道超时")??;
    wire::send(&mut socket, &request).await?;
    match wire::receive(&mut socket).await? {
        tunnel_protocol::Response::Ready => {}
        tunnel_protocol::Response::Error { message } => {
            anyhow::bail!("服务端拒绝 Endpoint 入口: {message}")
        }
        _ => anyhow::bail!("服务端未确认 Endpoint 入口连接"),
    }
    let (rd, wr) = tokio::io::split(incoming);
    wire::stream_bridge_metered(socket, rd, wr, |_| {}, |_| {}).await
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

fn allowed_source(address: IpAddr, rules: &[endpoint_ingress::SecurityRule]) -> bool {
    rules.is_empty()
        || rules
            .iter()
            .find(|rule| cidr_contains(&rule.cidr, address))
            .is_some_and(|rule| rule.action == endpoint_ingress::SecurityAction::Allow)
}

fn cidr_contains(cidr: &str, address: IpAddr) -> bool {
    let Some((network, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(prefix)) = (network.parse::<IpAddr>(), prefix.parse::<u8>()) else {
        return false;
    };
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

fn classify(error: &anyhow::Error) -> AppliedStatus {
    if error.to_string().contains("绑定 Endpoint") {
        AppliedStatus::Occupied
    } else if error.to_string().contains("尚未启用") {
        AppliedStatus::Unsupported
    } else {
        AppliedStatus::Rejected
    }
}

fn reason_code(error: &anyhow::Error) -> String {
    if error.to_string().contains("尚未启用") {
        "unsupported_protocol".into()
    } else if error.to_string().contains("绑定 Endpoint") {
        "listen_occupied".into()
    } else {
        "invalid_ingress_config".into()
    }
}
