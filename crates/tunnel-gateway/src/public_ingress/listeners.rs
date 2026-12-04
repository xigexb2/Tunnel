//! 显式绑定每种公共监听，停机时一并取消所有入口任务

use super::{HealthSnapshot, PublicIngress, health::HealthChecks, http, http3, https, tcpmux};
use crate::{ServerHooks, TrustedProxyPeers};
use anyhow::{Context, Result, ensure};
use std::{
    future::pending,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Weak},
};
use tokio::net::TcpListener;
use tunnel_session::State;
use tunnel_storage::{Database, PublicKind, PublicRoute};

mod config;
mod managed;
mod web;
pub use config::PublicListenerConfig;
use https::identity::PublicCertificates;
use managed::Managed;
pub use managed::PublicListenerReservation;

#[derive(Clone, Default)]
pub struct PublicEndpoints {
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    pub tcpmux: Option<SocketAddr>,
    pub https_terminate: Option<SocketAddr>,
    pub https_http3: Option<SocketAddr>,
    health: Arc<HealthChecks>,
    socket_ports: Arc<tokio::sync::watch::Sender<()>>,
    managed: Option<Weak<Managed>>,
    web: Weak<web::Web>,
    routing: Weak<PublicIngress>,
    certificates: Option<Arc<PublicCertificates>>,
}

impl PublicEndpoints {
    pub fn certificates(&self) -> Option<&Arc<PublicCertificates>> {
        self.certificates.as_ref()
    }

    pub(super) fn any_configured(&self) -> bool {
        self.http.is_some()
            || self.https.is_some()
            || self.tcpmux.is_some()
            || self.https_terminate.is_some()
            || self.https_http3.is_some()
    }

    pub fn validate_socket_route(&self, config: &tunnel_storage::PublicRouteConfig) -> Result<()> {
        if config.kind.is_socket() {
            ensure!(
                config.port.is_some_and(|port| self
                    .socket_endpoint(config.kind)
                    .is_some_and(|endpoint| endpoint.port() == port)),
                "请选择已配置的 WS/WSS 入口端口"
            );
        }
        Ok(())
    }

    pub fn socket_endpoint(&self, kind: PublicKind) -> Option<SocketAddr> {
        match kind {
            PublicKind::Ws => self.http,
            PublicKind::Wss => self.https_terminate,
            _ => None,
        }
    }

    pub fn invalidate_socket_ports(&self) {
        self.socket_ports.send_replace(());
    }

    pub(super) fn watch_socket_ports(&self) -> tokio::sync::watch::Receiver<()> {
        self.socket_ports.subscribe()
    }

    pub fn listens(&self, kind: PublicKind) -> bool {
        if kind.is_socket() && self.socket_endpoint(kind).is_none() {
            return false;
        }
        let kind = kind.listener_kind();
        if let Some(managed) = &self.managed {
            return managed
                .upgrade()
                .is_some_and(|managed| managed.listening(kind));
        }
        self.configures(kind)
    }

    fn configures(&self, kind: PublicKind) -> bool {
        match kind {
            PublicKind::Http => {
                self.http.is_some() || self.https_terminate.is_some() || self.https_http3.is_some()
            }
            PublicKind::Https => self.https.is_some(),
            PublicKind::Tcpmux => self.tcpmux.is_some(),
            PublicKind::Ws => self.http.is_some(),
            PublicKind::Wss => self.https_terminate.is_some(),
        }
    }

    pub fn on_demand(&self) -> bool {
        self.managed.is_some()
    }

    /// 调用者持有映射写锁。启用路由在落库前预留内核套接字。
    pub async fn reserve(
        &self,
        kind: PublicKind,
        enabled: bool,
    ) -> Result<PublicListenerReservation> {
        if !enabled || self.managed.is_none() {
            return Ok(PublicListenerReservation::empty());
        }
        let managed = self
            .managed
            .as_ref()
            .and_then(Weak::upgrade)
            .context("公网专用入口已停止")?;
        let routing = self.routing.upgrade().context("公网专用入口尚未初始化")?;
        managed.reserve(kind.listener_kind(), routing).await
    }

    /// 关闭最后一条启用路由占用的专用入口。
    pub async fn close_unused(&self, db: &Database) -> Result<()> {
        if let Some(managed) = self.managed.as_ref().and_then(Weak::upgrade) {
            managed.close_unused(db).await?;
        }
        if let Some(web) = self.web.upgrade() {
            web.close_unused(&db.enabled_web_ports().await?).await?;
        }
        Ok(())
    }

    pub fn health(&self, route: &PublicRoute) -> HealthSnapshot {
        self.health
            .snapshot(route, self.listens_route(&route.config))
    }

    pub fn member_health(&self, route: &PublicRoute) -> Vec<HealthSnapshot> {
        self.health
            .member_statuses(route, self.listens_route(&route.config))
    }

    pub(super) fn candidates(
        &self,
        route: &PublicRoute,
        online: impl Fn(&str) -> bool,
    ) -> Vec<usize> {
        self.health.candidates(route, online)
    }

    pub fn invalidate_health(&self, id: &str) {
        self.health.invalidate(id);
    }
}

#[derive(Default)]
pub struct PublicListeners {
    http: Option<TcpListener>,
    https: Option<TcpListener>,
    tcpmux: Option<TcpListener>,
    termination: Option<TcpListener>,
    http3: Option<http3::Listener>,
    trusted_proxies: TrustedProxyPeers,
    managed: Option<Arc<Managed>>,
    web: Option<Arc<web::Web>>,
    routing: Option<Arc<PublicIngress>>,
    pub endpoints: PublicEndpoints,
}

impl PublicListeners {
    pub async fn configure(config: PublicListenerConfig, always_on: bool) -> Result<Self> {
        let certificates = config.identity.clone().map(PublicCertificates::new);
        if always_on {
            return Self::bind_config(config, certificates).await;
        }
        let mut endpoints = config.endpoints();
        endpoints.certificates = certificates;
        let managed = Managed::new(config);
        endpoints.managed = Some(Arc::downgrade(&managed));
        Ok(Self {
            endpoints,
            managed: Some(managed),
            ..Self::default()
        })
    }

    async fn bind_config(
        config: PublicListenerConfig,
        certificates: Option<Arc<PublicCertificates>>,
    ) -> Result<Self> {
        let (http, http_addr) = bind(config.http, "绑定 HTTP 域名入口").await?;
        let (https, https_addr) = bind(config.https, "绑定 HTTPS 透传入口").await?;
        let (tcpmux, tcpmux_addr) = bind(config.tcpmux, "绑定 TCPMUX 域名入口").await?;
        if let Some(runtime) = certificates
            .as_ref()
            .filter(|_| config.termination.is_some() || config.http3.is_some())
        {
            runtime.initial().await?;
        }
        let (termination, termination_addr) =
            bind(config.termination, "绑定 HTTPS 终止入口").await?;
        let http3 = config.http3.map(http3::Listener::bind).transpose()?;
        let endpoints = PublicEndpoints {
            http: http_addr,
            https: https_addr,
            tcpmux: tcpmux_addr,
            https_terminate: termination_addr,
            https_http3: http3.as_ref().map(http3::Listener::address),
            certificates,
            ..PublicEndpoints::default()
        };
        Ok(Self {
            http,
            https,
            tcpmux,
            termination,
            http3,
            endpoints,
            ..Self::default()
        })
    }

    pub async fn initialize(&mut self, state: Arc<State>, hooks: ServerHooks) -> Result<()> {
        if self.routing.is_some() {
            return Ok(());
        }
        let web = web::Web::new(Ipv4Addr::UNSPECIFIED.into())?;
        self.endpoints.web = Arc::downgrade(&web);
        let routing = PublicIngress::new(
            state,
            self.endpoints.clone(),
            hooks,
            self.trusted_proxies.clone(),
        );
        self.endpoints.routing = Arc::downgrade(&routing);
        if let Some(managed) = &self.managed {
            // 各入口故障独立，已保存路由在监听恢复后自动工作。
            if let Err(error) = managed.recover(routing.clone()).await {
                tracing::warn!(%error, "公网专用入口启动恢复未完成");
            }
        }
        if let Err(error) = web.recover(routing.clone()).await {
            tracing::warn!(%error, "业务 Web 入口启动恢复未完成");
        }
        self.web = Some(web);
        self.routing = Some(routing);
        Ok(())
    }

    pub fn with_trusted_proxies(mut self, peers: TrustedProxyPeers) -> Self {
        self.trusted_proxies = peers;
        self
    }

    pub async fn run(self, state: Arc<State>) -> Result<()> {
        self.run_with_hooks(state, ServerHooks::default()).await
    }

    /// 为公网业务接入使用独立的 HTTP 准入链。
    pub async fn run_with_hooks(mut self, state: Arc<State>, hooks: ServerHooks) -> Result<()> {
        self.initialize(state, hooks).await?;
        let routing = self.routing.as_ref().context("公网入口未初始化")?.clone();
        let health = self.endpoints.health.clone();
        let certificates = self.endpoints.certificates.clone();
        let web = self.web.take().context("业务 Web 入口未初始化")?;
        let dynamic = web.maintain(routing.clone());
        let reload = async move {
            match certificates {
                Some(runtime) => runtime.run().await,
                None => pending().await,
            }
        };
        if let Some(managed) = self.managed {
            tokio::try_join!(
                health.run(routing.clone()),
                managed.maintain(routing),
                reload,
                dynamic,
            )?;
        } else {
            tokio::try_join!(health.run(routing), self.run_bound(), reload, dynamic)?;
        }
        Ok(())
    }

    async fn run_bound(self) -> Result<()> {
        let routing = self.routing.context("公网入口未初始化")?;
        tokio::try_join!(
            async {
                match self.http3 {
                    Some(listener) => listener.run(routing.clone()).await,
                    None => pending().await,
                }
            },
            async {
                match self.http {
                    Some(listener) => http::run(listener, routing.clone()).await,
                    None => pending().await,
                }
            },
            async {
                match self.https {
                    Some(listener) => https::run(listener, routing.clone()).await,
                    None => pending().await,
                }
            },
            async {
                match self.tcpmux {
                    Some(listener) => tcpmux::run(listener, routing.clone()).await,
                    None => pending().await,
                }
            },
            async {
                match self.termination {
                    Some(listener) => {
                        https::run_termination(
                            listener,
                            routing.clone(),
                            self.endpoints.certificates,
                        )
                        .await
                    }
                    None => pending().await,
                }
            },
        )?;
        Ok(())
    }
}

async fn bind(
    address: Option<SocketAddr>,
    context: &'static str,
) -> Result<(Option<TcpListener>, Option<SocketAddr>)> {
    let Some(address) = address else {
        return Ok((None, None));
    };
    let listener = TcpListener::bind(address)
        .await
        .with_context(|| format!("{context} {address}"))?;
    let actual = listener.local_addr()?;
    tracing::info!(address = %actual, "{context}成功");
    Ok((Some(listener), Some(actual)))
}
