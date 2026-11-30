//! 显式绑定每种公共监听，停机时一并取消所有入口任务

use super::{HealthSnapshot, PublicIngress, health::HealthChecks, http, http3, https, tcpmux};
use crate::{ServerHooks, TrustedProxyPeers};
use anyhow::{Context, Result};
use std::{
    future::pending,
    net::SocketAddr,
    sync::{Arc, Weak},
};
use tokio::net::TcpListener;
use tunnel_session::State;
use tunnel_storage::{Database, PublicKind, PublicRoute};

mod managed;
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
    managed: Option<Weak<Managed>>,
    routing: Weak<PublicIngress>,
}

impl PublicEndpoints {
    pub(super) fn any_configured(&self) -> bool {
        self.http.is_some()
            || self.https.is_some()
            || self.tcpmux.is_some()
            || self.https_terminate.is_some()
            || self.https_http3.is_some()
    }

    pub fn listens(&self, kind: PublicKind) -> bool {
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
        managed.reserve(kind, routing).await
    }

    /// 关闭最后一条启用路由占用的专用入口。
    pub async fn close_unused(&self, db: &Database) -> Result<()> {
        if let Some(managed) = self.managed.as_ref().and_then(Weak::upgrade) {
            managed.close_unused(db).await?;
        }
        Ok(())
    }

    pub fn health(&self, route: &PublicRoute) -> HealthSnapshot {
        self.health.snapshot(route, self.listens(route.config.kind))
    }

    pub fn member_health(&self, route: &PublicRoute) -> Vec<HealthSnapshot> {
        self.health
            .member_statuses(route, self.listens(route.config.kind))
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

#[derive(Clone, Default)]
pub struct PublicListenerConfig {
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    pub tcpmux: Option<SocketAddr>,
    pub termination: Option<(SocketAddr, https::identity::PublicIdentitySource)>,
    pub http3: Option<(SocketAddr, https::identity::PublicIdentitySource)>,
}

impl PublicListenerConfig {
    fn endpoints(&self) -> PublicEndpoints {
        PublicEndpoints {
            http: self.http,
            https: self.https,
            tcpmux: self.tcpmux,
            https_terminate: self.termination.as_ref().map(|(address, _)| *address),
            https_http3: self.http3.as_ref().map(|(address, _)| *address),
            ..PublicEndpoints::default()
        }
    }

    fn configures(&self, kind: PublicKind) -> bool {
        match kind {
            PublicKind::Http => {
                self.http.is_some() || self.termination.is_some() || self.http3.is_some()
            }
            PublicKind::Https => self.https.is_some(),
            PublicKind::Tcpmux => self.tcpmux.is_some(),
        }
    }

    fn for_kind(&self, kind: PublicKind) -> Self {
        match kind {
            PublicKind::Http => Self {
                http: self.http,
                termination: self.termination.clone(),
                http3: self.http3.clone(),
                ..Self::default()
            },
            PublicKind::Https => Self {
                https: self.https,
                ..Self::default()
            },
            PublicKind::Tcpmux => Self {
                tcpmux: self.tcpmux,
                ..Self::default()
            },
        }
    }
}

#[derive(Default)]
pub struct PublicListeners {
    http: Option<TcpListener>,
    https: Option<TcpListener>,
    tcpmux: Option<TcpListener>,
    termination: Option<(
        TcpListener,
        https::identity::PublicIdentitySource,
        https::identity::Generation,
    )>,
    http3: Option<http3::Listener>,
    trusted_proxies: TrustedProxyPeers,
    managed: Option<Arc<Managed>>,
    routing: Option<Arc<PublicIngress>>,
    pub endpoints: PublicEndpoints,
}

impl PublicListeners {
    pub async fn configure(config: PublicListenerConfig, always_on: bool) -> Result<Self> {
        if always_on {
            return Self::bind_config(config).await;
        }
        let mut endpoints = config.endpoints();
        let managed = Managed::new(config);
        endpoints.managed = Some(Arc::downgrade(&managed));
        Ok(Self {
            endpoints,
            managed: Some(managed),
            ..Self::default()
        })
    }

    async fn bind_config(config: PublicListenerConfig) -> Result<Self> {
        Self::bind(config.http, config.https, config.tcpmux, config.termination)
            .await?
            .with_http3(config.http3)
            .await
    }

    pub async fn initialize(&mut self, state: Arc<State>, hooks: ServerHooks) -> Result<()> {
        if self.routing.is_some() {
            return Ok(());
        }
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
        self.routing = Some(routing);
        Ok(())
    }

    async fn bind(
        http: Option<SocketAddr>,
        https: Option<SocketAddr>,
        tcpmux: Option<SocketAddr>,
        termination: Option<(SocketAddr, https::identity::PublicIdentitySource)>,
    ) -> Result<Self> {
        let (http, http_addr) = bind(http, "绑定 HTTP 域名入口").await?;
        let (https, https_addr) = bind(https, "绑定 HTTPS 透传入口").await?;
        let (tcpmux, tcpmux_addr) = bind(tcpmux, "绑定 TCPMUX 域名入口").await?;
        let (termination, termination_addr) = if let Some((addr, path)) = termination {
            let identity = https::identity::load_initial(&path).await?;
            let (listener, bound) = bind(Some(addr), "绑定 HTTPS 终止入口").await?;
            (listener.map(|listener| (listener, path, identity)), bound)
        } else {
            (None, None)
        };
        let endpoints = PublicEndpoints {
            http: http_addr,
            https: https_addr,
            tcpmux: tcpmux_addr,
            https_terminate: termination_addr,
            https_http3: None,
            ..PublicEndpoints::default()
        };
        Ok(Self {
            http,
            https,
            tcpmux,
            termination,
            endpoints,
            ..Self::default()
        })
    }

    async fn with_http3(
        mut self,
        configuration: Option<(SocketAddr, https::identity::PublicIdentitySource)>,
    ) -> Result<Self> {
        if let Some((address, identity)) = configuration {
            let listener = http3::Listener::bind(address, identity).await?;
            self.endpoints.https_http3 = Some(listener.address());
            self.http3 = Some(listener);
        }
        Ok(self)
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
        if let Some(managed) = self.managed {
            tokio::try_join!(health.run(routing.clone()), managed.maintain(routing))?;
        } else {
            tokio::try_join!(health.run(routing), self.run_bound())?;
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
                    Some((listener, path, identity)) => {
                        https::run_termination(listener, routing.clone(), path, identity).await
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
