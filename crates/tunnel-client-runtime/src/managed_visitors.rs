//! 控制会话为访问端下发短租约，批量预留监听套接字后再应用。

use super::{VisitRoute, VisitorListener};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{Kind, Request, managed_visitors};

mod reservation;
use reservation::Reservations;

type Binding = (SocketAddr, bool);

pub(crate) struct ManagedVisitors {
    config: Config,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    listeners: BTreeMap<Binding, Listener>,
    stopping: Vec<Listener>,
    reservations: Reservations,
}

struct Listener {
    route: watch::Sender<Arc<VisitRoute>>,
    expires: watch::Sender<Instant>,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.expires.send_replace(Instant::now());
    }
}

impl ManagedVisitors {
    pub(crate) fn new(config: &Config, identity: watch::Receiver<Arc<ActiveIdentity>>) -> Self {
        Self {
            config: config.clone(),
            identity,
            listeners: BTreeMap::new(),
            stopping: Vec::new(),
            reservations: Reservations::default(),
        }
    }

    pub(crate) async fn apply(&mut self, config: managed_visitors::Config) -> Request {
        let managed_visitors::Config {
            grant,
            revision,
            lease_seconds,
            routes,
        } = config;
        let applied = self.install(grant, lease_seconds, routes).await;
        if let Err(error) = &applied {
            tracing::warn!(%error, "托管访问者配置未应用");
        }
        Request::VisitorConfigApplied {
            grant,
            revision,
            applied: applied.is_ok(),
        }
    }

    async fn install(
        &mut self,
        grant: uuid::Uuid,
        lease_seconds: u8,
        routes: Vec<managed_visitors::Route>,
    ) -> Result<()> {
        ensure!(
            !grant.is_nil() && (1..=60).contains(&lease_seconds),
            "托管访问租约无效"
        );
        ensure!(
            routes.len() <= managed_visitors::MAX_ROUTES,
            "托管访问监听数量超限"
        );
        self.wait_stopped().await?;
        self.expire_reservations();
        let expires = Instant::now() + Duration::from_secs(u64::from(lease_seconds));
        let mut desired = BTreeSet::new();
        let mut staged = Vec::with_capacity(routes.len());
        for route in routes {
            tunnel_protocol::validate_path(&route.path)?;
            ensure!(
                route.xtcp_retry.is_none_or(|policy| {
                    route.kind == managed_visitors::Kind::Xtcp && policy.valid()
                }),
                "托管访问者的 XTCP 重试策略无效"
            );
            ensure!(
                managed_visitors::valid_listener(route.listen),
                "托管访问监听地址无效"
            );
            let (scheme, address) = route
                .gateway_endpoint
                .split_once("://")
                .context("业务入口地址无效")?;
            ensure!(
                matches!(
                    scheme,
                    "tcp"
                        | "tls"
                        | "quic"
                        | "ws"
                        | "wss"
                        | "https"
                        | "https+h1"
                        | "http"
                        | "http+h1"
                        | "http+h2"
                ) && !address.is_empty()
                    && !address.contains(['/', '?', '#', '@']),
                "业务入口协议或地址无效"
            );
            let kind = route.kind.transport();
            let key = (route.listen, kind == Kind::Udp);
            ensure!(desired.insert(key), "托管访问监听重复");
            let listener = match self.listeners.get(&key) {
                Some(active) if !active.task.is_finished() => None,
                _ if self.reservations.matches(key, &route.path) => None,
                _ => Some(VisitorListener::bind(route.listen, kind)?),
            };
            staged.push((key, Arc::new(VisitRoute::managed(route, grant)), listener));
        }

        for (key, route, listener) in staged {
            let listener = listener.or_else(|| self.reservations.take(key, &route.path));
            if let Some(listener) = listener {
                self.listeners
                    .insert(key, self.start(listener, route, expires));
            } else if let Some(active) = self.listeners.get(&key) {
                active.route.send_replace(route);
                active.expires.send_replace(expires);
            }
        }
        let removed = self
            .listeners
            .extract_if(.., |key, _| !desired.contains(key));
        self.stopping.extend(removed.map(|(_, listener)| listener));
        for listener in &self.stopping {
            listener.expires.send_replace(Instant::now());
        }
        self.wait_stopped().await
    }

    async fn wait_stopped(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        while let Some(listener) = self.stopping.last_mut() {
            // 收尾超时后继续跟踪旧任务，下次下发也要等端口实际释放。
            let result = timeout_at(deadline, &mut listener.task)
                .await
                .context("等待释放托管访问监听超时")?;
            self.stopping.pop();
            result.context("托管访问监听关闭失败")?;
        }
        Ok(())
    }

    fn start(
        &self,
        listener: VisitorListener,
        route: Arc<VisitRoute>,
        expires: Instant,
    ) -> Listener {
        let (route, routes) = watch::channel(route);
        let (expires, lease) = watch::channel(expires);
        let config = self.config.clone();
        let identity = self.identity.clone();
        let task = tokio::spawn(async move {
            if let Err(error) = listener
                .serve_until(config, identity, routes, wait_expired(lease))
                .await
            {
                tracing::warn!(%error, "托管访问监听退出");
            }
        });
        Listener {
            route,
            expires,
            task,
        }
    }
}

async fn wait_expired(mut lease: watch::Receiver<Instant>) {
    loop {
        let deadline = *lease.borrow_and_update();
        tokio::select! {
            biased;
            changed = lease.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = sleep_until(deadline) => return,
        }
    }
}
