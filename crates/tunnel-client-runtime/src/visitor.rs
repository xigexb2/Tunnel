//! 保留本地监听，并在开始读写 TCP 业务字节前选择访问路径。

use super::{expect_ready, p2p, udp};
use anyhow::{Result, ensure};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinSet,
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{
    self as protocol, Kind, PrivateKind, Request, managed_visitors, p2p::NEGOTIATION_BUDGET,
};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

mod tcp;
mod warm;

/// 新接入的本地连接从同一快照读取路由、密钥及备用策略。
#[derive(Clone, PartialEq, Eq)]
pub struct VisitRoute {
    pub path: String,
    private: Option<PrivateVisit>,
    fallback: Option<XtcpFallback>,
    managed: Option<ManagedVisit>,
}

#[derive(Clone, PartialEq, Eq)]
struct ManagedVisit {
    endpoint: String,
    grant: Uuid,
    kind: managed_visitors::Kind,
    xtcp_retry: Option<managed_visitors::XtcpRetryPolicy>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PrivateVisit {
    pub kind: PrivateKind,
    pub secret: String,
}

#[derive(Clone, PartialEq, Eq)]
struct XtcpFallback {
    path: String,
    secret: String,
    direct_timeout_ms: u64,
}

impl VisitRoute {
    pub const fn new(path: String, private: Option<PrivateVisit>) -> Self {
        Self {
            path,
            private,
            fallback: None,
            managed: None,
        }
    }

    pub(super) fn managed(route: managed_visitors::Route, grant: Uuid) -> Self {
        Self {
            path: route.path,
            private: None,
            fallback: None,
            managed: Some(ManagedVisit {
                endpoint: route.gateway_endpoint,
                grant,
                kind: route.kind,
                xtcp_retry: route.xtcp_retry,
            }),
        }
    }

    pub(super) fn endpoint<'a>(&'a self, default: &'a str) -> &'a str {
        self.managed
            .as_ref()
            .map_or(default, |managed| managed.endpoint.as_str())
    }

    /// 租约续订只替换访问凭据，已建立的相同路由保持连接。
    pub(super) fn same_scope(&self, other: &Self) -> bool {
        self.path == other.path
            && self.private == other.private
            && self.fallback == other.fallback
            && self
                .managed
                .as_ref()
                .map(|entry| (&entry.endpoint, entry.kind))
                == other
                    .managed
                    .as_ref()
                    .map(|entry| (&entry.endpoint, entry.kind))
    }

    pub fn with_xtcp_fallback(
        mut self,
        path: String,
        secret: String,
        direct_timeout_ms: Option<u64>,
    ) -> Result<Self> {
        ensure!(self.xtcp().is_some(), "仅 XTCP 允许配置备用访问路径");
        let direct_timeout_ms = Self::validate_fallback(&self.path, &path, direct_timeout_ms)?;
        ensure!(
            protocol::valid_private_secret(&secret),
            "备用访问密钥格式无效"
        );
        self.fallback = Some(XtcpFallback {
            path,
            secret,
            direct_timeout_ms,
        });
        Ok(self)
    }

    /// 在留存配置前校验备用路径和等待预算，即使对应监听已停用。
    pub fn validate_fallback(primary: &str, path: &str, timeout_ms: Option<u64>) -> Result<u64> {
        protocol::validate_path(path)?;
        ensure!(path != primary, "备用访问路径必须与 XTCP 路径不同");
        let maximum = NEGOTIATION_BUDGET.as_millis() as u64;
        let timeout = timeout_ms.unwrap_or(maximum);
        ensure!(
            (100..=maximum).contains(&timeout),
            "备用访问的直连等待须为 100 到 {maximum} 毫秒"
        );
        Ok(timeout)
    }

    pub fn xtcp_fallback(&self) -> Option<(&str, u64)> {
        self.fallback
            .as_ref()
            .map(|entry| (entry.path.as_str(), entry.direct_timeout_ms))
    }

    fn xtcp(&self) -> Option<&PrivateVisit> {
        self.private
            .as_ref()
            .filter(|entry| entry.kind == PrivateKind::Xtcp)
    }

    pub(super) fn request(&self, transport: Kind) -> Result<Request> {
        if let Some(entry) = &self.managed {
            return Ok(Request::VisitManaged {
                grant: entry.grant,
                kind: entry.kind,
            });
        }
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

/// 预留套接字供配置重载使用，在提交前不处理业务。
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
        self.serve_until(config, identity, route, std::future::pending())
            .await
    }

    pub(super) async fn serve_until(
        self,
        config: Config,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
        route: watch::Receiver<Arc<VisitRoute>>,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        match self {
            Self::Tcp(listener) => visit_tcp(listener, config, identity, route, shutdown).await,
            Self::Udp(listener) => udp::visit(listener, config, identity, route, shutdown).await,
        }
    }
}

async fn visit_tcp(
    listener: TcpListener,
    config: Config,
    id: watch::Receiver<Arc<ActiveIdentity>>,
    mut route: watch::Receiver<Arc<VisitRoute>>,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<()> {
    let config = Arc::new(config);
    let slots = Arc::new(Semaphore::new(256));
    let mut backoff = Arc::new(p2p::Backoff::default());
    let mut reusable = Arc::new(p2p::reusable::Pool::default());
    let mut applied = route.borrow().clone();
    let mut prewarm = warm::Supervisor::start(&config, &id, &route, &reusable, &backoff);
    let mut tasks = JoinSet::new();
    tracing::info!(addr = %listener.local_addr()?, "本地 TCP 访问端口已就绪");
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                tasks.shutdown().await;
                return Ok(());
            }
            changed = route.changed() => {
                if changed.is_err() {
                    tasks.shutdown().await;
                    return Ok(());
                }
                let latest = route.borrow_and_update().clone();
                if !applied.same_scope(&latest) {
                    tasks.shutdown().await;
                    backoff = Arc::new(p2p::Backoff::default());
                    reusable = Arc::new(p2p::reusable::Pool::default());
                    prewarm.replace(&reusable, &backoff);
                }
                applied = latest;
            }
            Some(_) = tasks.join_next() => {}
            next = listener.accept() => {
                let (tcp, _) = next?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                let (route, id) = (route.borrow().clone(), id.borrow().clone());
                let config = config.clone();
                if !Arc::ptr_eq(&applied, &route) {
                    if !applied.same_scope(&route) {
                        tasks.shutdown().await;
                        backoff = Arc::new(p2p::Backoff::default());
                        reusable = Arc::new(p2p::reusable::Pool::default());
                        prewarm.replace(&reusable, &backoff);
                    }
                    applied = route.clone();
                }
                let backoff = backoff.clone();
                let reusable = reusable.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = tcp::forward(tcp, &config, &id, &route, &backoff, &reusable).await {
                        tracing::debug!(error = %format_args!("{error:#}"), "TCP 访问已结束");
                    }
                });
            }
        }
    }
}

pub(super) async fn open(
    endpoint: &str,
    id: &ActiveIdentity,
    path: &str,
    attempt: Option<&str>,
    request: Request,
) -> Result<Socket> {
    let socket = match attempt {
        Some(attempt) => wire::connect_p2p_fallback(endpoint, path, &id.tls, attempt).await?,
        None => wire::connect_visitor(endpoint, path, &id.tls, false, &request).await?,
    };
    ready(socket, &request).await
}

async fn ready(mut socket: Socket, request: &Request) -> Result<Socket> {
    wire::send(&mut socket, request).await?;
    expect_ready(&mut socket).await?;
    Ok(socket)
}
