#![forbid(unsafe_code)]

//! provider 验证本地目标白名单，visitor 将本地连接封装到业务路径

use anyhow::{Context, Result, bail, ensure};
use std::{collections::HashSet, future::pending, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_pki as pki;
use tunnel_protocol::{Kind, PrivateKind, Request, Response, proxy_protocol};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

mod p2p;
pub mod plugins;
mod udp;

/// 新接入的本地连接从同一快照读取路由与授权密钥。
#[derive(Clone, PartialEq, Eq)]
pub struct VisitRoute {
    pub path: String,
    pub private: Option<PrivateVisit>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PrivateVisit {
    pub kind: PrivateKind,
    pub secret: String,
}

impl VisitRoute {
    fn request(&self, transport: Kind) -> Result<Request> {
        let Some(private) = &self.private else {
            return Ok(Request::Visit { kind: transport });
        };
        ensure!(
            private.kind.transport() == transport,
            "本地监听与私有映射的协议不一致"
        );
        Ok(Request::VisitPrivate {
            kind: private.kind,
            secret: private.secret.clone(),
        })
    }
}

pub async fn service(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    allowed: Vec<SocketAddr>,
    relay_endpoint: Option<String>,
) -> Result<()> {
    let (_tx, rx) = watch::channel(Arc::new(allowed.into_iter().collect()));
    service_with_reload(config, identity, rx, relay_endpoint, None).await
}

/// 许可更新只影响接下来收到的工作命令，已建立会话继续使用原目标。
pub async fn service_with_reload(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    allowed: watch::Receiver<Arc<HashSet<SocketAddr>>>,
    relay_endpoint: Option<String>,
    online: Option<watch::Sender<bool>>,
) -> Result<()> {
    let mut jobs = JoinSet::new();
    let slots = Arc::new(Semaphore::new(256));
    loop {
        let old = identity.borrow().clone();
        let relay = relay_endpoint
            .as_deref()
            .map(|endpoint| wire::RelayConnector::new(endpoint, &old.tls).map(Arc::new))
            .transpose()?;
        let outcome = control(
            &config,
            &old,
            &allowed,
            &slots,
            &mut jobs,
            relay.as_ref(),
            online.as_ref(),
        )
        .await;
        if let Some(online) = &online {
            online.send_replace(false);
        }
        match outcome {
            Ok(new) => {
                identity.send_replace(Arc::new(new));
                continue;
            }
            Err(error) => {
                tracing::warn!(error = %format_args!("{error:#}"), "控制连接已断开，将重连")
            }
        }
        ensure!(
            identity.borrow().identity.expires_at > pki::now(),
            "设备身份已过期"
        );
        sleep(Duration::from_secs(2)).await;
    }
}

async fn control(
    config: &Config,
    id: &Arc<ActiveIdentity>,
    allowed: &watch::Receiver<Arc<HashSet<SocketAddr>>>,
    slots: &Arc<Semaphore>,
    jobs: &mut JoinSet<()>,
    relay: Option<&Arc<wire::RelayConnector>>,
    online: Option<&watch::Sender<bool>>,
) -> Result<ActiveIdentity> {
    let p2p_enabled = config.dial.upstream_proxy.is_none();
    let mut socket = wire::connect_control(&config.endpoint, &id.tls, p2p_enabled, true).await?;
    wire::send(&mut socket, &Request::Control).await?;
    expect_ready(&mut socket).await?;
    tracing::info!("控制连接已就绪");
    if let Some(online) = online {
        online.send_replace(true);
    }
    let mut rotation: Option<std::pin::Pin<Box<_>>> = None;
    let mut retry_at = Instant::now();
    loop {
        while jobs.try_join_next().is_some() {}
        // 换证在独立连接进行，签发慢或失败时保持原控制连接正常收发。
        let response = tokio::select! {
            response = wire::receive(&mut socket) => response?,
            renewed = async {
                match &mut rotation {
                    Some(job) => job.await,
                    None => pending().await,
                }
            } => {
                match renewed {
                    Ok(new) => return Ok(new),
                    Err(error) => tracing::warn!(%error, "设备轮换失败，将重试"),
                }
                rotation = None;
                retry_at = Instant::now() + Duration::from_secs(15);
                continue;
            }
        };
        let (ticket, target, action) = match response {
            Response::RotateIdentity { operation_id } => {
                if rotation.is_none() && Instant::now() >= retry_at {
                    rotation = Some(Box::pin(config.rotate(id, Some(operation_id))));
                }
                continue;
            }
            Response::Heartbeat { rotate: true } => {
                if rotation.is_none() && Instant::now() >= retry_at {
                    rotation = Some(Box::pin(config.rotate(id, None)));
                }
                continue;
            }
            Response::Heartbeat { .. } => continue,
            Response::Open {
                ticket,
                target,
                kind,
            } => (
                ticket,
                target,
                match kind {
                    Kind::Tcp => RelayWork::Tcp(None),
                    Kind::Udp => RelayWork::Udp { session: false },
                },
            ),
            Response::OpenProxyTcp {
                ticket,
                target,
                version,
                source,
                destination,
            } => (
                ticket,
                target,
                RelayWork::Tcp(Some(ProxyTcp {
                    version,
                    source,
                    destination,
                })),
            ),
            Response::OpenDatagrams { ticket, target } => {
                (ticket, target, RelayWork::Udp { session: true })
            }
            Response::OpenP2p { access_id, target } => {
                if p2p_enabled
                    && allowed.borrow().contains(&target)
                    && let Ok(permit) = slots.clone().try_acquire_owned()
                {
                    let (config, id) = (config.clone(), id.clone());
                    jobs.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = p2p::provide(&config, &id, access_id, target).await {
                            tracing::debug!(%error, "XTCP 提供端直连已结束");
                        }
                    });
                }
                continue;
            }
            _ => bail!("控制响应无效"),
        };
        if !allowed.borrow().contains(&target) {
            tracing::warn!("目标不在本地许可列表中");
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let Some(relay) = relay.cloned() else {
            tracing::warn!("客户端未配置独立工作中继入口");
            continue;
        };
        jobs.spawn(async move {
            let _permit = permit;
            if let Err(error) = work(&relay, ticket, target, action).await {
                tracing::debug!(%error, "工作连接已结束");
            }
        });
    }
}

enum RelayWork {
    Tcp(Option<ProxyTcp>),
    Udp { session: bool },
}

struct ProxyTcp {
    version: proxy_protocol::Version,
    source: SocketAddr,
    destination: SocketAddr,
}

async fn work(
    relay: &wire::RelayConnector,
    ticket: Uuid,
    target: SocketAddr,
    action: RelayWork,
) -> Result<()> {
    let mut socket = relay.connect().await?;
    wire::send(&mut socket, &Request::Bind { ticket }).await?;
    expect_ready(&mut socket).await?;
    match action {
        RelayWork::Tcp(proxy) => {
            let tcp = match timeout(Duration::from_secs(5), open_tcp_target(target, proxy)).await {
                Ok(Ok(tcp)) => tcp,
                _ => {
                    return wire::send(
                        &mut socket,
                        &Response::Error {
                            message: "目标连接失败".into(),
                        },
                    )
                    .await;
                }
            };
            wire::send(&mut socket, &Response::Ready).await?;
            wire::tcp_bridge(socket, tcp).await
        }
        RelayWork::Udp { session } => udp::provide(socket, target, session).await,
    }
}

async fn open_tcp_target(target: SocketAddr, proxy: Option<ProxyTcp>) -> Result<TcpStream> {
    let header = proxy
        .map(|metadata| {
            proxy_protocol::encode(
                metadata.version,
                Kind::Tcp,
                metadata.source,
                metadata.destination,
            )
        })
        .transpose()?;
    let mut tcp = TcpStream::connect(target).await?;
    wire::tune_tcp(&tcp);
    if let Some(header) = header {
        // 先完整写入协议头，随后才通知网关开始转发业务数据。
        tcp.write_all(header.as_ref()).await?;
    }
    Ok(tcp)
}

async fn expect_ready(socket: &mut Socket) -> Result<()> {
    match wire::receive(socket).await? {
        Response::Ready => Ok(()),
        Response::Error { message } => bail!("{message}"),
        _ => bail!("服务端未确认就绪"),
    }
}

async fn open_visit(
    config: &Config,
    id: &ActiveIdentity,
    route: &VisitRoute,
    kind: Kind,
    attempt: Option<&str>,
) -> Result<Socket> {
    let mut socket = match attempt {
        Some(attempt) => {
            wire::connect_p2p_fallback(&config.endpoint, &route.path, &id.tls, attempt).await?
        }
        None => wire::connect(&config.endpoint, &route.path, &id.tls).await?,
    };
    wire::send(&mut socket, &route.request(kind)?).await?;
    expect_ready(&mut socket).await?;
    Ok(socket)
}

pub async fn visit(
    config: Config,
    id: watch::Receiver<Arc<ActiveIdentity>>,
    listen: SocketAddr,
    route: VisitRoute,
    kind: Kind,
) -> Result<()> {
    let binding = VisitorListener::bind(listen, kind).await?;
    let (_tx, rx) = watch::channel(Arc::new(route));
    binding.serve(config, id, rx).await
}

/// 预留套接字供配置重载使用，成功提交前不处理业务。
pub enum VisitorListener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl VisitorListener {
    pub async fn bind(listen: SocketAddr, kind: Kind) -> Result<Self> {
        ensure!(listen.ip().is_loopback(), "访问端需要回环监听地址");
        match kind {
            Kind::Tcp => Ok(Self::Tcp(TcpListener::bind(listen).await?)),
            Kind::Udp => Ok(Self::Udp(UdpSocket::bind(listen).await?)),
        }
    }

    pub async fn serve(
        self,
        config: Config,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
        route: watch::Receiver<Arc<VisitRoute>>,
    ) -> Result<()> {
        match self {
            Self::Tcp(listener) => visit_tcp(listener, config, identity, route).await,
            Self::Udp(listener) => udp::visit(listener, config, identity, route).await,
        }
    }
}

async fn visit_tcp(
    listener: TcpListener,
    config: Config,
    id: watch::Receiver<Arc<ActiveIdentity>>,
    route: watch::Receiver<Arc<VisitRoute>>,
) -> Result<()> {
    let config = Arc::new(config);
    let slots = Arc::new(Semaphore::new(256));
    let backoff = Arc::new(p2p::Backoff::default());
    let mut tasks = JoinSet::new();
    tracing::info!(addr = %listener.local_addr()?, "本地 TCP 访问端口已就绪");
    loop {
        tokio::select! {
            next = listener.accept() => {
                let (tcp, _) = next?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                let (config, route, id) = (config.clone(), route.borrow().clone(), id.borrow().clone());
                let backoff = backoff.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let result = async {
                        wire::tune_tcp(&tcp);
                        let mut fallback = None;
                        if config.dial.upstream_proxy.is_none()
                            && let Some(private) = route.private.as_ref().filter(|entry| entry.kind == PrivateKind::Xtcp)
                            && backoff.try_direct()
                        {
                            let attempt = Uuid::new_v4().to_string();
                            match p2p::visit(&config, &id, &route.path, &private.secret, &attempt).await {
                                Ok(direct) => {
                                    backoff.record(false);
                                    let result = direct.bridge(tcp).await;
                                    if result.is_err() {
                                        backoff.record(true);
                                    }
                                    return result;
                                }
                                Err(error) => {
                                    fallback = Some(attempt);
                                    backoff.record(true);
                                    tracing::info!(%error, "XTCP 协商结束，使用授权中继");
                                }
                            }
                        }
                        let socket = open_visit(&config, &id, &route, Kind::Tcp, fallback.as_deref())
                            .await.context("打开 TCP 业务隧道")?;
                        wire::tcp_bridge(socket, tcp).await
                    }.await;
                    if let Err(error) = result { tracing::debug!(error = %format_args!("{error:#}"), "TCP 访问已结束"); }
                });
            }
            Some(_) = tasks.join_next() => {}
        }
    }
}
