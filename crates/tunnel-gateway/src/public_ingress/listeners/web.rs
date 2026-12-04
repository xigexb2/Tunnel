//! 按端口资源共享 Web 监听，数据库提交后启用新入口

use super::{PublicEndpoints, PublicIngress, PublicListenerReservation, http3};
use anyhow::{Context, Result};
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

use tunnel_storage::PublicRouteConfig;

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

#[derive(Default)]
struct Slot {
    tcp: Option<Running>,
    udp: Option<Running>,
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
                tracing::warn!(port, %error, "业务 Web 入口停止，等待重新绑定");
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
    port: u16,
    tcp: Option<TcpListener>,
    udp: Option<http3::Listener>,
    routing: Arc<PublicIngress>,
    web: Arc<Web>,
}

impl Reservation {
    pub(super) fn activate(mut self) {
        let slot = self.slots.entry(self.port).or_default();
        if let Some(listener) = self.tcp.take() {
            slot.tcp = Some(Running::spawn(
                self.port,
                tcp::run(listener, self.routing.clone(), self.web.tcp_limits.clone()),
            ));
        }
        if let Some(listener) = self.udp.take() {
            slot.udp = Some(Running::spawn(
                self.port,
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

    pub(super) fn listening(&self, port: u16, http3: bool) -> bool {
        self.slots.try_lock().is_ok_and(|slots| {
            slots.get(&port).is_some_and(|slot| {
                Running::live(&slot.tcp) && (!http3 || Running::live(&slot.udp))
            })
        })
    }

    pub(super) async fn reserve(
        self: &Arc<Self>,
        port: u16,
        http3: bool,
        routing: Arc<PublicIngress>,
    ) -> Result<Option<Reservation>> {
        let slots = self.slots.clone().lock_owned().await;
        let address = SocketAddr::new(self.bind, port);
        let existing = slots.get(&port);
        let new_tcp = existing.is_none_or(|slot| !Running::live(&slot.tcp));
        let new_udp = http3 && existing.is_none_or(|slot| !Running::live(&slot.udp));
        if !new_tcp && !new_udp {
            return Ok(None);
        }
        let tcp = if new_tcp {
            Some(
                TcpListener::bind(address)
                    .await
                    .with_context(|| format!("绑定业务 Web TCP 入口 {address}"))?,
            )
        } else {
            None
        };
        let udp = new_udp
            .then(|| http3::Listener::bind(address))
            .transpose()?;
        Ok(Some(Reservation {
            slots,
            port,
            tcp,
            udp,
            routing,
            web: self.clone(),
        }))
    }

    pub(super) async fn close_unused(&self, needed: &[(u16, bool)]) -> Result<()> {
        let active: HashMap<_, _> = needed.iter().copied().collect();
        let mut shutdown = Vec::new();
        {
            let mut slots = self.slots.lock().await;
            slots.retain(|port, slot| {
                if let Some(&http3) = active.get(port) {
                    if !http3 {
                        shutdown.extend(slot.udp.take());
                    }
                    true
                } else {
                    shutdown.extend(slot.tcp.take());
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
        .context("等待业务 Web 入口释放超时")
    }

    pub(super) async fn recover(self: &Arc<Self>, routing: Arc<PublicIngress>) -> Result<()> {
        let needed = routing.state.db.enabled_web_ports().await?;
        self.close_unused(&needed).await?;
        for (port, http3) in needed {
            match self.reserve(port, http3, routing.clone()).await {
                Ok(Some(reservation)) => reservation.activate(),
                Ok(None) => {}
                Err(error) => tracing::warn!(port, %error, "业务 Web 入口等待重新绑定"),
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
                tracing::warn!(%error, "业务 Web 入口恢复未完成");
            }
        }
    }

    async fn refresh_certificates(&self, routing: &PublicIngress) -> Result<()> {
        let mut active = self.h3_active.subscribe();
        loop {
            active.wait_for(|active| *active).await?;
            tokio::select! {
                result = self.h3.refresh(&routing.state, routing.endpoints.certificates().cloned()) => result?,
                inactive = active.wait_for(|active| !*active) => { inactive?; }
            }
        }
    }
}

impl PublicEndpoints {
    pub fn listens_route(&self, config: &PublicRouteConfig) -> bool {
        match config.listen_port {
            Some(port) => self
                .web
                .upgrade()
                .is_some_and(|web| web.listening(port, config.web_http3)),
            None => self.listens(config.kind),
        }
    }

    /// 在持久化之前预留使用端口资源的 Web 监听
    pub async fn reserve_route(
        &self,
        config: &PublicRouteConfig,
    ) -> Result<PublicListenerReservation> {
        let Some(port) = config.listen_port else {
            return self.reserve(config.kind, config.enabled).await;
        };
        if !config.enabled {
            return Ok(PublicListenerReservation::empty());
        }
        let web = self.web.upgrade().context("业务 Web 入口尚未初始化")?;
        let routing = self.routing.upgrade().context("业务 Web 入口已停止")?;
        Ok(PublicListenerReservation::from_web(
            web.reserve(port, config.web_http3, routing).await?,
        ))
    }
}
