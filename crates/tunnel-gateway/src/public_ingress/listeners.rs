//! 显式绑定每种公共监听，停机时一并取消所有入口任务

use super::{HealthSnapshot, PublicIngress, health::HealthChecks, http, http3, https, tcpmux};
use crate::{ServerHooks, TrustedProxyPeers};
use anyhow::{Context, Result, ensure};
use std::{
    future::pending,
    net::SocketAddr,
    sync::{Arc, Weak},
};
use tokio::net::TcpListener;
use tunnel_session::State;
use tunnel_storage::{Database, PublicKind, PublicRoute};

mod managed;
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
    managed: Option<Weak<Managed>>,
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
    fn certificate_source(&self) -> Result<Option<https::identity::PublicIdentitySource>> {
        let https = self.termination.as_ref().map(|(_, source)| source);
        let http3 = self.http3.as_ref().map(|(_, source)| source);
        ensure!(
            https.zip(http3).is_none_or(|(left, right)| left == right),
            "HTTPS 与 HTTP/3 必须使用同一公网证书源"
        );
        Ok(https.or(http3).cloned())
    }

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
    termination: Option<TcpListener>,
    http3: Option<http3::Listener>,
    trusted_proxies: TrustedProxyPeers,
    managed: Option<Arc<Managed>>,
    routing: Option<Arc<PublicIngress>>,
    pub endpoints: PublicEndpoints,
}

impl PublicListeners {
    pub async fn configure(config: PublicListenerConfig, always_on: bool) -> Result<Self> {
        let certificates = config.certificate_source()?.map(PublicCertificates::new);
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
        let https_terminate = config.termination.map(|(address, _)| address);
        let https_http3 = config.http3.map(|(address, _)| address);
        if https_terminate.is_some() {
            certificates
                .as_ref()
                .context("未配置公网业务证书")?
                .initial()
                .await?;
        }
        let (termination, termination_addr) = bind(https_terminate, "绑定 HTTPS 终止入口").await?;
        let http3 = match https_http3 {
            Some(address) => {
                let runtime = certificates.clone().context("未配置 HTTP/3 业务证书")?;
                Some(http3::Listener::bind(address, runtime).await?)
            }
            None => None,
        };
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
                reload
            )?;
        } else {
            tokio::try_join!(health.run(routing), self.run_bound(), reload)?;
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
                        let runtime = self
                            .endpoints
                            .certificates
                            .context("未加载公网证书运行状态")?;
                        https::run_termination(listener, routing.clone(), runtime).await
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
