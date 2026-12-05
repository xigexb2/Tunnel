//! 按端口资源共享 Web 和 TCPMUX 监听，数据库提交后启用新入口。

use super::super::http3;
use super::{PublicEndpoints, PublicIngress, PublicListenerReservation};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, OwnedMutexGuard, Semaphore, watch},
    task::JoinHandle,
    time::{MissedTickBehavior, interval, timeout},
};

use tunnel_storage::{PublicKind, PublicListenerPort, PublicRouteConfig};

mod tcp;
const RECOVERY_INTERVAL: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct Web {
    bind: IpAddr,
    slots: Arc<Mutex<Slots>>,
    h3: Arc<http3::CertificateRegistry>,
    h3_active: watch::Sender<bool>,
    tcp_limits: Arc<Semaphore>,
    h3_limits: Arc<http3::Limits>,
}

type Slots = HashMap<u16, Slot>;
type WebPortUses = HashMap<u16, (Option<PublicKind>, bool)>;

#[derive(Default)]
struct Slot {
    tcp: Option<RunningTcp>,
    udp: Option<Running>,
}

struct RunningTcp {
    kind: PublicKind,
    task: Running,
}

impl RunningTcp {
    fn serves(&self, kind: PublicKind) -> bool {
        !self.task.0.is_finished() && self.kind == kind
    }
}

struct Running(JoinHandle<Result<()>>);

impl Running {
    fn live(handle: &Option<Self>) -> bool {
        handle
            .as_ref()
            .is_some_and(|running| !running.0.is_finished())
    }

    fn spawn(port: u16, task: impl Future<Output = Result<()>> + Send + 'static) -> Self {
        Self(tokio::spawn(async move {
            let result = task.await;
            if let Err(error) = &result {
                tracing::warn!(port, %error, "共享业务入口停止，等待重新绑定");
            }
            result
        }))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct Reservation {
    slots: OwnedMutexGuard<Slots>,
    entry: PublicListenerPort,
    tcp: Option<TcpListener>,
    udp: Option<http3::Listener>,
    routing: Arc<PublicIngress>,
    web: Arc<Web>,
}

impl Reservation {
    pub(super) fn activate(mut self) {
        let slot = self.slots.entry(self.entry.port).or_default();
        if let Some(listener) = self.tcp.take() {
            let kind = self.entry.kind;
            let task = Running::spawn(
                self.entry.port,
                tcp::run(
                    listener,
                    self.routing.clone(),
                    self.web.tcp_limits.clone(),
                    kind,
                ),
            );
            slot.tcp = Some(RunningTcp { kind, task });
        }
        if let Some(listener) = self.udp.take() {
            slot.udp = Some(Running::spawn(
                self.entry.port,
                listener.run_web(
                    self.routing,
                    self.web.h3.clone(),
                    self.web.h3_limits.clone(),
                ),
            ));
            self.web.h3_active.send_if_modified(|active| {
                let changed = !*active;
                *active = true;
                changed
            });
        }
    }
}

impl Web {
    pub(super) fn new(bind: IpAddr) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            bind,
            slots: Arc::default(),
            h3: Arc::new(http3::CertificateRegistry::new()?),
            h3_active: watch::Sender::new(false),
            tcp_limits: Arc::new(Semaphore::new(512)),
            h3_limits: Arc::default(),
        }))
    }

    pub(super) fn listens_kind(&self, kind: PublicKind) -> bool {
        self.slots.try_lock().is_ok_and(|slots| {
            slots
                .values()
                .any(|slot| slot.tcp.as_ref().is_some_and(|tcp| tcp.serves(kind)))
        })
    }

    pub(super) fn listening(&self, entry: &PublicListenerPort) -> bool {
        self.slots.try_lock().is_ok_and(|slots| {
            slots.get(&entry.port).is_some_and(|slot| {
                slot.tcp.as_ref().is_some_and(|tcp| tcp.serves(entry.kind))
                    && (!entry.http3 || Running::live(&slot.udp))
            })
        })
    }

    pub(super) async fn reserve(
        self: &Arc<Self>,
        entry: PublicListenerPort,
        routing: Arc<PublicIngress>,
    ) -> Result<Option<Reservation>> {
        let slots = self.slots.clone().lock_owned().await;
        let address = SocketAddr::new(self.bind, entry.port);
        let existing = slots.get(&entry.port);
        let current_tcp = existing.and_then(|slot| slot.tcp.as_ref());
        let new_tcp = current_tcp.is_none_or(|tcp| tcp.task.0.is_finished());
        ensure!(
            new_tcp || current_tcp.is_some_and(|tcp| tcp.kind == entry.kind),
            "业务端口已由另一种 TCP 协议使用"
        );
        let new_udp = entry.http3 && existing.is_none_or(|slot| !Running::live(&slot.udp));
        if !new_udp && !new_tcp {
            return Ok(None);
        }
        let tcp = if new_tcp {
            Some(
                tunnel_transport::bind_tcp_listener(address)
                    .with_context(|| format!("绑定共享业务 TCP 入口 {address}"))?,
            )
        } else {
            None
        };
        let udp = new_udp
            .then(|| http3::Listener::bind(address))
            .transpose()?;
        Ok(Some(Reservation {
            slots,
            entry,
            tcp,
            udp,
            routing,
            web: self.clone(),
        }))
    }

    pub(super) async fn close_unused(&self, needed: &[PublicListenerPort]) -> Result<()> {
        let active: HashMap<_, _> = needed.iter().map(|entry| (entry.port, entry)).collect();
        let mut shutdown = Vec::new();
        {
            let mut slots = self.slots.lock().await;
            slots.retain(|port, slot| {
                if let Some(entry) = active.get(port)
                    && slot.tcp.as_ref().is_some_and(|tcp| tcp.kind == entry.kind)
                {
                    if !entry.http3 {
                        shutdown.extend(slot.udp.take());
                    }
                    true
                } else {
                    shutdown.extend(slot.tcp.take().map(|tcp| tcp.task));
                    shutdown.extend(slot.udp.take());
                    false
                }
            });
            let running = slots.values().any(|slot| Running::live(&slot.udp));
            self.h3_active.send_if_modified(|active| {
                let changed = *active != running;
                *active = running;
                changed
            });
            for task in &shutdown {
                task.0.abort();
            }
        }
        timeout(STOP_TIMEOUT, async {
            for mut task in shutdown {
                let _ = (&mut task.0).await;
            }
        })
        .await
        .context("等待共享业务入口释放超时")
    }

    pub(super) async fn recover(self: &Arc<Self>, routing: Arc<PublicIngress>) -> Result<()> {
        let needed = routing.state.db.enabled_web_ports().await?;
        self.close_unused(&needed).await?;
        for entry in needed {
            let port = entry.port;
            match self.reserve(entry, routing.clone()).await {
                Ok(Some(reservation)) => reservation.activate(),
                Ok(None) => {}
                Err(error) => tracing::warn!(port, %error, "共享业务入口等待重新绑定"),
            }
        }
        Ok(())
    }

    pub(super) async fn maintain(self: Arc<Self>, routing: Arc<PublicIngress>) -> Result<()> {
        tokio::try_join!(
            self.recover_loop(&routing),
            self.refresh_certificates(&routing)
        )?;
        Ok(())
    }

    async fn recover_loop(self: &Arc<Self>, routing: &Arc<PublicIngress>) -> Result<()> {
        let mut timer = interval(RECOVERY_INTERVAL);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            let _guard = routing.state.mapping_gate.write().await;
            if let Err(error) = self.recover(routing.clone()).await {
                tracing::warn!(%error, "共享业务入口恢复未完成");
            }
        }
    }

    async fn refresh_certificates(&self, routing: &PublicIngress) -> Result<()> {
        let mut active = self.h3_active.subscribe();
        loop {
            active.wait_for(|active| *active).await?;
            tokio::select! {
                result = self.h3.refresh(&routing.state) => result?,
                inactive = active.wait_for(|active| !*active) => { inactive?; }
            }
        }
    }
}

impl PublicEndpoints {
    /// 返回共享入口监听地址及由业务路由占用的端口。
    pub async fn web_port_snapshot(&self) -> Option<(IpAddr, WebPortUses)> {
        let web = self.web.upgrade()?;
        let slots = web.slots.lock().await;
        let ports = slots
            .iter()
            .map(|(port, slot)| {
                let tcp = slot.tcp.as_ref().filter(|tcp| !tcp.task.0.is_finished());
                (*port, (tcp.map(|tcp| tcp.kind), Running::live(&slot.udp)))
            })
            .collect();
        Some((web.bind, ports))
    }

    pub fn listens_route(&self, config: &PublicRouteConfig) -> bool {
        match config.listen_port {
            Some(port) => self
                .web
                .upgrade()
                .is_some_and(|web| web.listening(&listener_entry(config, port))),
            None => {
                !matches!(config.kind, PublicKind::Http | PublicKind::Tcpmux)
                    && self.listens(config.kind)
            }
        }
    }

    /// 在持久化之前预留使用端口资源的业务监听。
    pub async fn reserve_route(
        &self,
        config: &PublicRouteConfig,
    ) -> Result<PublicListenerReservation> {
        self.reserve_route_listener(config, config.enabled).await
    }

    /// 新建路由必须先确认监听可绑定，停用配置无需激活预留。
    pub async fn reserve_new_route(
        &self,
        config: &PublicRouteConfig,
    ) -> Result<PublicListenerReservation> {
        ensure!(
            config.listen_port.is_some() || self.configures(config.kind),
            "该公网业务类型未配置监听地址"
        );
        self.reserve_route_listener(config, true).await
    }

    async fn reserve_route_listener(
        &self,
        config: &PublicRouteConfig,
        reserve: bool,
    ) -> Result<PublicListenerReservation> {
        config.validate_listener_port()?;
        let Some(port) = config.listen_port else {
            return self.reserve(config.kind, reserve).await;
        };
        if !reserve {
            return Ok(PublicListenerReservation::empty());
        }
        let web = self.web.upgrade().context("共享业务入口尚未初始化")?;
        let routing = self.routing.upgrade().context("共享业务入口已停止")?;
        Ok(PublicListenerReservation::from_web(
            web.reserve(listener_entry(config, port), routing).await?,
        ))
    }
}

fn listener_entry(config: &PublicRouteConfig, port: u16) -> PublicListenerPort {
    PublicListenerPort {
        port,
        kind: config.kind,
        http3: config.web_http3,
    }
}
