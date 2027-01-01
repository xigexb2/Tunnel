//! 保留本地监听，并在开始读写 TCP 业务字节前选择访问路径。

use super::{audit, expect_ready, p2p, udp};
use anyhow::Result;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinSet,
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{Kind, Request, managed_visitors};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

mod tcp;
mod warm;

/// 每条本地连接从服务端下发的同一快照读取路由和租约。
#[derive(Clone, PartialEq, Eq)]
pub(super) struct VisitRoute {
    pub(super) path: String,
    pub(super) endpoint: String,
    pub(super) grant: Uuid,
    pub(super) kind: managed_visitors::Kind,
    pub(super) forward_source: bool,
    pub(super) xtcp_retry: Option<managed_visitors::XtcpRetryPolicy>,
}

impl VisitRoute {
    pub(super) fn managed(route: managed_visitors::Route, grant: Uuid) -> Self {
        Self {
            path: route.path,
            endpoint: route.gateway_endpoint,
            grant,
            kind: route.kind,
            forward_source: route.forward_source.unwrap_or_default(),
            xtcp_retry: route.xtcp_retry,
        }
    }

    /// 租约续订只替换访问凭据，已建立的相同路由保持连接。
    pub(super) fn same_scope(&self, other: &Self) -> bool {
        self.path == other.path
            && self.endpoint == other.endpoint
            && self.kind == other.kind
            && self.forward_source == other.forward_source
    }

    pub(super) fn request(&self, peer: SocketAddr) -> Request {
        if self.forward_source {
            Request::VisitManagedSource {
                grant: self.grant,
                kind: self.kind,
                peer,
            }
        } else {
            Request::VisitManaged {
                grant: self.grant,
                kind: self.kind,
            }
        }
    }
}

/// 预留套接字供配置重载使用，在提交前不处理业务。
pub(super) enum VisitorListener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl VisitorListener {
    pub(super) fn reserve(listen: SocketAddr, kind: Kind) -> std::io::Result<Self> {
        match kind {
            Kind::Tcp => wire::reserve_tcp_listener(listen).map(Self::Tcp),
            Kind::Udp => Self::bind(listen, kind),
        }
    }

    pub(super) fn bind(listen: SocketAddr, kind: Kind) -> std::io::Result<Self> {
        match kind {
            Kind::Tcp => wire::bind_tcp_listener(listen).map(Self::Tcp),
            Kind::Udp => wire::bind_udp_listener(listen).map(Self::Udp),
        }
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
            Self::Udp(listener) => udp::visit(listener, identity, route, shutdown).await,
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
    let listen = listener.local_addr()?;
    audit::success(
        "client",
        &applied.endpoint,
        "visitor.listen",
        &format!("protocol=tcp listen={listen}"),
    );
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
            next = wire::accept_tcp(&listener) => {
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
                        audit::failure(
                            "client",
                            &route.endpoint,
                            "visitor.forward",
                            "failure",
                            &format!("protocol=tcp error={error:#}"),
                        );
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
