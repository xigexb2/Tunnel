//! 显式绑定每种公共监听，停机时一并取消所有入口任务

use super::{HealthSnapshot, PublicIngress, health::HealthChecks, http, https, tcpmux};
use crate::ServerHooks;
use anyhow::{Context, Result};
use std::{future::pending, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::net::TcpListener;
use tunnel_session::State;
use tunnel_storage::{PublicKind, PublicRoute};

#[derive(Clone, Default)]
pub struct PublicEndpoints {
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    pub tcpmux: Option<SocketAddr>,
    pub https_terminate: Option<SocketAddr>,
    health: Arc<HealthChecks>,
}

impl PublicEndpoints {
    pub(super) fn any_listening(&self) -> bool {
        self.http.is_some()
            || self.https.is_some()
            || self.tcpmux.is_some()
            || self.https_terminate.is_some()
    }

    pub fn listens(&self, kind: PublicKind) -> bool {
        match kind {
            PublicKind::Http => self.http.is_some() || self.https_terminate.is_some(),
            PublicKind::Https => self.https.is_some(),
            PublicKind::Tcpmux => self.tcpmux.is_some(),
        }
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

pub struct PublicListeners {
    http: Option<TcpListener>,
    https: Option<TcpListener>,
    tcpmux: Option<TcpListener>,
    termination: Option<(TcpListener, PathBuf)>,
    pub endpoints: PublicEndpoints,
}

impl PublicListeners {
    pub async fn bind(
        http: Option<SocketAddr>,
        https: Option<SocketAddr>,
        tcpmux: Option<SocketAddr>,
        termination: Option<(SocketAddr, PathBuf)>,
    ) -> Result<Self> {
        let (http, http_addr) = bind(http, "绑定 HTTP 域名入口").await?;
        let (https, https_addr) = bind(https, "绑定 HTTPS 透传入口").await?;
        let (tcpmux, tcpmux_addr) = bind(tcpmux, "绑定 TCPMUX 域名入口").await?;
        let (termination, termination_addr) = if let Some((addr, path)) = termination {
            let (listener, bound) = bind(Some(addr), "绑定 HTTPS 终止入口").await?;
            (listener.map(|listener| (listener, path)), bound)
        } else {
            (None, None)
        };
        let endpoints = PublicEndpoints {
            http: http_addr,
            https: https_addr,
            tcpmux: tcpmux_addr,
            https_terminate: termination_addr,
            health: Arc::default(),
        };
        Ok(Self {
            http,
            https,
            tcpmux,
            termination,
            endpoints,
        })
    }

    pub async fn run(self, state: Arc<State>) -> Result<()> {
        self.run_with_hooks(state, ServerHooks::default()).await
    }

    /// 为公网业务接入使用独立的 HTTP 准入链。
    pub async fn run_with_hooks(self, state: Arc<State>, hooks: ServerHooks) -> Result<()> {
        let health = self.endpoints.health.clone();
        let routing = PublicIngress::new(state, self.endpoints, hooks);
        tokio::try_join!(
            health.run(routing.clone()),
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
                    Some((listener, identity)) => {
                        https::run_termination(listener, routing.clone(), identity).await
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
    let listener = TcpListener::bind(address).await.context(context)?;
    let actual = listener.local_addr()?;
    tracing::info!(address = %actual, "{context}成功");
    Ok((Some(listener), Some(actual)))
}
