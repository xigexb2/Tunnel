//! 公网业务端口随路由按需监听，管理端只保留运行资源的弱引用。

use super::{HealthSnapshot, PublicIngress, health::HealthChecks};
use crate::{ServerHooks, TrustedProxyPeers};
use anyhow::{Context, Result};
use std::{
    net::IpAddr,
    sync::{Arc, Weak},
};
use tunnel_session::State;
use tunnel_storage::{Database, PublicRoute};

mod web;

/// 端口预留受映射写锁保护。事务提交后才开始接入，写入失败时随对象释放。
#[must_use]
pub struct PublicListenerReservation(Option<web::Reservation>);

impl PublicListenerReservation {
    pub fn activate(self) {
        if let Some(reservation) = self.0 {
            reservation.activate();
        }
    }
}

/// 管理端可查询的监听和后端健康状态。
#[derive(Clone, Default)]
pub struct PublicEndpoints {
    health: Arc<HealthChecks>,
    socket_ports: Arc<tokio::sync::watch::Sender<()>>,
    web: Weak<web::Web>,
    routing: Weak<PublicIngress>,
}

impl PublicEndpoints {
    pub fn invalidate_socket_ports(&self) {
        self.socket_ports.send_replace(());
    }

    pub(super) fn watch_socket_ports(&self) -> tokio::sync::watch::Receiver<()> {
        self.socket_ports.subscribe()
    }

    /// 持有映射写锁时，释放最后一条已启用路由不再使用的套接字。
    pub async fn close_unused(&self, db: &Database) -> Result<()> {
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

/// 持有公网监听及路由任务的运行资源，管理端索引只保留弱引用
pub struct PublicListeners {
    bind: IpAddr,
    trusted_proxies: TrustedProxyPeers,
    web: Option<Arc<web::Web>>,
    routing: Option<Arc<PublicIngress>>,
    pub endpoints: PublicEndpoints,
}

impl PublicListeners {
    pub fn new(bind: IpAddr) -> Self {
        Self {
            bind,
            trusted_proxies: Default::default(),
            web: None,
            routing: None,
            endpoints: Default::default(),
        }
    }

    /// 初始化运行资源并尝试恢复已启用端口，单个入口恢复失败由维护任务重试
    pub async fn initialize(&mut self, state: Arc<State>, hooks: ServerHooks) -> Result<()> {
        if self.routing.is_some() {
            return Ok(());
        }
        state.db.validate_public_route_ports().await?;
        let web = web::Web::new(self.bind)?;
        self.endpoints.web = Arc::downgrade(&web);
        let routing = PublicIngress::new(
            state,
            self.endpoints.clone(),
            hooks,
            self.trusted_proxies.clone(),
        );
        self.endpoints.routing = Arc::downgrade(&routing);
        if let Err(error) = web.recover(routing.clone()).await {
            tracing::warn!(%error, "共享业务入口启动恢复未完成");
        }
        self.web = Some(web);
        self.routing = Some(routing);
        Ok(())
    }

    /// 设定可信代理，应在初始化创建路由状态之前调用
    pub fn with_trusted_proxies(mut self, peers: TrustedProxyPeers) -> Self {
        self.trusted_proxies = peers;
        self
    }

    /// 以默认准入钩子运行公网入口和后端健康检查
    pub async fn run(self, state: Arc<State>) -> Result<()> {
        self.run_with_hooks(state, ServerHooks::default()).await
    }

    /// 为公网业务接入使用独立的 HTTP 准入链。
    pub async fn run_with_hooks(mut self, state: Arc<State>, hooks: ServerHooks) -> Result<()> {
        self.initialize(state, hooks).await?;
        let routing = self.routing.as_ref().context("公网入口未初始化")?.clone();
        let health = self.endpoints.health.clone();
        let web = self.web.take().context("共享业务入口未初始化")?;
        tokio::try_join!(health.run(routing.clone()), web.maintain(routing))?;
        Ok(())
    }
}
