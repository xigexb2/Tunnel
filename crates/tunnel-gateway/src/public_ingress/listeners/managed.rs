//! 公网专用监听依据已启用业务类型绑定，释放在同一代写入内完成。

use super::{PublicIngress, PublicListenerConfig, PublicListeners, web};
use anyhow::{Context, Result, ensure};
use std::{array, sync::Arc, time::Duration};
use tokio::{
    sync::{Mutex, OwnedMutexGuard},
    task::JoinHandle,
    time::{MissedTickBehavior, interval, timeout},
};
use tunnel_storage::{Database, PublicKind};

const KINDS: [PublicKind; 2] = [PublicKind::Http, PublicKind::Https];
const RECOVERY_INTERVAL: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct Managed {
    config: PublicListenerConfig,
    slots: [Arc<Mutex<Option<Running>>>; KINDS.len()],
}

struct Running(JoinHandle<Result<()>>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
pub struct PublicListenerReservation {
    fixed: Option<Reserved>,
    web: Option<web::Reservation>,
}

struct Reserved {
    slot: OwnedMutexGuard<Option<Running>>,
    listeners: PublicListeners,
}

impl PublicListenerReservation {
    pub(super) fn empty() -> Self {
        Self::default()
    }

    pub(super) fn from_web(reservation: Option<web::Reservation>) -> Self {
        Self {
            web: reservation,
            ..Self::default()
        }
    }

    /// 保存成功后立即开始投递。保存失败时临时监听随预留对象释放。
    pub fn activate(self) {
        if let Some(web) = self.web {
            web.activate();
        }
        let Some(Reserved {
            mut slot,
            listeners,
        }) = self.fixed
        else {
            return;
        };
        *slot = Some(Running(tokio::spawn(async move {
            let result = listeners.run_bound().await;
            if let Err(error) = &result {
                tracing::warn!(%error, "公网专用入口任务退出，等待恢复");
            }
            result
        })));
    }
}

impl Managed {
    pub(super) fn new(config: PublicListenerConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            slots: array::from_fn(|_| Arc::new(Mutex::new(None))),
        })
    }

    pub(super) fn listening(&self, kind: PublicKind) -> bool {
        let slot = &self.slots[index(kind)];
        // 预留只会锁住此前未工作的监听；主请求和状态查询无需等待绑定。
        slot.try_lock()
            .is_ok_and(|slot| slot.as_ref().is_some_and(|task| !task.0.is_finished()))
    }

    pub(super) async fn reserve(
        &self,
        kind: PublicKind,
        routing: Arc<PublicIngress>,
    ) -> Result<PublicListenerReservation> {
        if self.listening(kind) {
            return Ok(PublicListenerReservation::empty());
        }
        let mut slot = self.slots[index(kind)].clone().lock_owned().await;
        if slot
            .as_ref()
            .is_some_and(|running| !running.0.is_finished())
        {
            return Ok(PublicListenerReservation::empty());
        }
        slot.take();
        let config = self.config.for_kind(kind);
        ensure!(config.configures(kind), "该公网业务类型未配置监听地址");
        let mut listeners =
            PublicListeners::bind_config(config, routing.endpoints.certificates().cloned()).await?;
        listeners.routing = Some(routing);
        Ok(PublicListenerReservation {
            fixed: Some(Reserved { slot, listeners }),
            ..PublicListenerReservation::default()
        })
    }

    pub(super) async fn close_unused(&self, db: &Database) -> Result<()> {
        let enabled = listener_kinds(db).await?;
        for kind in KINDS.into_iter().filter(|kind| !enabled.contains(kind)) {
            self.close(kind).await?;
        }
        Ok(())
    }

    pub(super) async fn recover(&self, routing: Arc<PublicIngress>) -> Result<()> {
        let enabled = listener_kinds(&routing.state.db).await?;
        for kind in KINDS.into_iter().filter(|kind| !enabled.contains(kind)) {
            self.close(kind).await?;
        }
        for kind in enabled
            .into_iter()
            .filter(|kind| self.config.configures(*kind))
        {
            match self.reserve(kind, routing.clone()).await {
                Ok(reservation) => reservation.activate(),
                Err(error) => tracing::warn!(?kind, %error, "公网专用入口等待重新绑定"),
            }
        }
        Ok(())
    }

    pub(super) async fn maintain(&self, routing: Arc<PublicIngress>) -> Result<()> {
        if !routing.endpoints.any_configured() {
            return std::future::pending().await;
        }
        let mut ticks = interval(RECOVERY_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let _guard = routing.state.mapping_gate.write().await;
            if let Err(error) = self.recover(routing.clone()).await {
                tracing::warn!(%error, "公网专用入口恢复未完成");
            }
        }
    }

    async fn close(&self, kind: PublicKind) -> Result<()> {
        let mut slot = self.slots[index(kind)].lock().await;
        let Some(task) = slot.as_mut() else {
            return Ok(());
        };
        // 先取消入口监听任务再等待套接字释放，无需等待访问流或数据库读锁。
        task.0.abort();
        let _ = timeout(STOP_TIMEOUT, &mut task.0)
            .await
            .context("等待公网专用入口释放超时")?;
        *slot = None;
        Ok(())
    }
}

async fn listener_kinds(db: &Database) -> Result<Vec<PublicKind>> {
    let configured = db.enabled_public_kinds().await?;
    let mut enabled = Vec::new();
    for kind in configured {
        let kind = kind.listener_kind();
        if KINDS.contains(&kind) && !enabled.contains(&kind) {
            enabled.push(kind);
        }
    }
    Ok(enabled)
}

fn index(kind: PublicKind) -> usize {
    match kind {
        PublicKind::Http => 0,
        PublicKind::Https => 1,
        PublicKind::Ws | PublicKind::Wss => 0,
        PublicKind::Tcpmux => unreachable!("TCPMUX 使用共享业务端口池"),
    }
}
