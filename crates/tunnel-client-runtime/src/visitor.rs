//! 保留本地监听，并在开始读写 TCP 业务字节前选择访问路径。

use super::{expect_ready, p2p, udp};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinSet,
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{self as protocol, Kind, PrivateKind, Request, p2p::NEGOTIATION_BUDGET};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

/// 新接入的本地连接从同一快照读取路由、密钥及备用策略。
#[derive(Clone, PartialEq, Eq)]
pub struct VisitRoute {
    pub path: String,
    private: Option<PrivateVisit>,
    fallback: Option<XtcpFallback>,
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
        }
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
    let mut backoff = Arc::new(p2p::Backoff::default());
    let mut applied = route.borrow().clone();
    let mut tasks = JoinSet::new();
    tracing::info!(addr = %listener.local_addr()?, "本地 TCP 访问端口已就绪");
    loop {
        tokio::select! {
            next = listener.accept() => {
                let (tcp, _) = next?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                let (config, route, id) = (config.clone(), route.borrow().clone(), id.borrow().clone());
                if !Arc::ptr_eq(&applied, &route) {
                    if applied != route {
                        backoff = Arc::new(p2p::Backoff::default());
                    }
                    applied = route.clone();
                }
                let backoff = backoff.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = forward(tcp, &config, &id, &route, &backoff).await {
                        tracing::debug!(error = %format_args!("{error:#}"), "TCP 访问已结束");
                    }
                });
            }
            Some(_) = tasks.join_next() => {}
        }
    }
}

async fn forward(
    tcp: TcpStream,
    config: &Config,
    id: &ActiveIdentity,
    route: &VisitRoute,
    backoff: &p2p::Backoff,
) -> Result<()> {
    wire::tune_tcp(&tcp);
    let mut attempt = None;
    if !config.endpoint.starts_with("https://")
        && !id.tls.uses_upstream_proxy()
        && let Some(xtcp) = route.xtcp()
        && backoff.try_direct()
    {
        // 只有同一映射的自动中继可以与这次直连关联。
        let relay_attempt = route.fallback.is_none().then(|| Uuid::new_v4().to_string());
        let budget = route.fallback.as_ref().map_or(NEGOTIATION_BUDGET, |entry| {
            Duration::from_millis(entry.direct_timeout_ms)
        });
        match p2p::visit(
            config,
            id,
            &route.path,
            &xtcp.secret,
            relay_attempt.as_deref(),
            budget,
        )
        .await
        {
            Ok(direct) => {
                backoff.record(false);
                let result = direct.bridge(tcp).await;
                if result.is_err() {
                    backoff.record(true);
                }
                return result;
            }
            Err(error) => {
                backoff.record(true);
                attempt = relay_attempt;
                if route.fallback.is_none() {
                    tracing::info!(%error, "XTCP 协商结束，使用授权中继");
                } else {
                    tracing::debug!(%error, "XTCP 协商结束，尝试备用访问路径");
                }
            }
        }
    }
    // 协商任务已释放信令和 QUIC 对端。收到备用授权前，本地业务流仍未被读取。
    let socket = if let Some(fallback) = &route.fallback {
        let socket = open(
            config,
            id,
            &fallback.path,
            None,
            Request::VisitPrivate {
                kind: PrivateKind::Stcp,
                secret: fallback.secret.clone(),
            },
        )
        .await
        .context("打开 XTCP 备用 STCP 路径")?;
        tracing::info!(path = %fallback.path, "XTCP 已使用授权备用路径");
        socket
    } else {
        open(
            config,
            id,
            &route.path,
            attempt.as_deref(),
            route.request(Kind::Tcp)?,
        )
        .await
        .context("打开 TCP 业务隧道")?
    };
    wire::tcp_bridge(socket, tcp).await
}

pub(super) async fn open(
    config: &Config,
    id: &ActiveIdentity,
    path: &str,
    attempt: Option<&str>,
    request: Request,
) -> Result<Socket> {
    let mut socket = match attempt {
        Some(attempt) => {
            wire::connect_p2p_fallback(&config.endpoint, path, &id.tls, attempt).await?
        }
        None => wire::connect_visitor(&config.endpoint, path, &id.tls, false, &request).await?,
    };
    wire::send(&mut socket, &request).await?;
    expect_ready(&mut socket).await?;
    Ok(socket)
}
