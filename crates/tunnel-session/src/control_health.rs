//! 控制心跳按单调时钟计时，通知采样按各代连接的连续观测推进

use super::{Control, DeviceUse, State};
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::time::Instant;
use tunnel_protocol::control_auth::{HEARTBEAT_DEFAULT_SECS, heartbeat_timeout_secs};
use uuid::Uuid;

const CAPACITY: usize = 65_536;
const RETENTION: Duration = Duration::from_secs(86_400 + 300);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

pub(super) struct RecentDisconnects {
    deadlines: HashMap<String, Deadline>,
    next_cleanup: Instant,
    started_at: i64,
}

impl Default for RecentDisconnects {
    fn default() -> Self {
        Self {
            deadlines: HashMap::new(),
            next_cleanup: Instant::now(),
            started_at: tunnel_pki::now(),
        }
    }
}

impl RecentDisconnects {
    /// 各协议共用清理策略，避免高频重连扩张断线设备集合。
    fn record_close(&mut self, device: &str, deadline: Deadline) {
        let now = Instant::now();
        if now >= self.next_cleanup {
            self.deadlines
                .retain(|_, stored| now < stored.instant + RETENTION);
            self.next_cleanup = now + CLEANUP_INTERVAL;
        }
        if self.deadlines.len() < CAPACITY || self.deadlines.contains_key(device) {
            self.deadlines.insert(device.to_owned(), deadline);
        }
    }

    pub(super) fn record_compat_close(&mut self, device: &str) {
        let timeout = Duration::from_secs(heartbeat_timeout_secs(HEARTBEAT_DEFAULT_SECS));
        self.record_close(device, Deadline::after(timeout));
    }
}

/// 当前进程观测出的在线状态，状态携带的记录时间采用 Unix 秒
pub enum DevicePresence {
    Connected(i64),
    Waiting,
    Disconnected(i64),
    Unobserved(i64),
}

#[derive(Clone, Copy)]
struct Deadline {
    instant: Instant,
    unix_secs: i64,
}

impl Deadline {
    fn after(timeout: Duration) -> Self {
        Self {
            instant: Instant::now() + timeout,
            unix_secs: tunnel_pki::now().saturating_add(timeout.as_secs() as i64),
        }
    }

    fn presence(self) -> DevicePresence {
        if Instant::now() < self.instant {
            DevicePresence::Waiting
        } else {
            DevicePresence::Disconnected(self.unix_secs)
        }
    }
}

struct HeartbeatTimes {
    first_at: Option<i64>,
    read_deadline: Deadline,
    confirmation: Deadline,
}

/// 由当前控制连接更新，供设备告警采样读取
pub struct ControlHeartbeat {
    timeout: Duration,
    times: Mutex<HeartbeatTimes>,
}

impl ControlHeartbeat {
    fn new(interval_secs: u16, prior: Option<Deadline>) -> Self {
        let timeout = Duration::from_secs(heartbeat_timeout_secs(interval_secs));
        let deadline = Deadline::after(timeout);
        Self {
            timeout,
            times: Mutex::new(HeartbeatTimes {
                first_at: None,
                read_deadline: deadline,
                // 新连接必须收到首个心跳才能证明此前的中断结束。
                confirmation: prior.unwrap_or(deadline),
            }),
        }
    }

    /// 返回本代连接下一次有效心跳的单调时钟截止时刻
    pub fn read_deadline(&self) -> Instant {
        self.times().read_deadline.instant
    }

    /// 在截止前确认心跳并刷新期限，逾期心跳返回 `false`，连接需重建
    pub fn receive(&self) -> bool {
        let mut times = self.times();
        if Instant::now() >= times.read_deadline.instant {
            return false;
        }
        let deadline = Deadline::after(self.timeout);
        times.first_at.get_or_insert_with(tunnel_pki::now);
        times.read_deadline = deadline;
        times.confirmation = deadline;
        true
    }

    fn times(&self) -> MutexGuard<'_, HeartbeatTimes> {
        self.times.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn presence(&self) -> DevicePresence {
        let times = self.times();
        match (times.confirmation.presence(), times.first_at) {
            (DevicePresence::Waiting, Some(first_at)) => DevicePresence::Connected(first_at),
            (presence, _) => presence,
        }
    }
}

impl State {
    /// 返回设备当前控制连接代次。入口授权必须绑定该代次，避免旧控制连接
    /// 在重连后继续使用已经撤销的租约。
    pub async fn control_generation(&self, device: &str) -> Option<Uuid> {
        self.controls
            .lock()
            .await
            .get(device)
            .map(|control| control.generation)
    }

    /// 在同一个控制索引临界区检查身份并接管会话，防止旧连接关闭时改写新会话的期限
    pub async fn register_control(
        &self,
        device: &str,
        device_use: &DeviceUse,
        mut control: Control,
    ) -> Result<Option<Arc<ControlHeartbeat>>> {
        let mut controls = self.controls.lock().await;
        ensure!(!device_use.is_revoked(), "设备已吊销");
        let previous = controls.get(device);
        ensure!(
            previous.is_none_or(|old| old.identity_generation <= control.identity_generation),
            "已有更新证书的控制连接"
        );
        let recent = self.control_health().deadlines.remove(device);
        control.heartbeat = control.heartbeat_secs.map(|interval| {
            let prior = previous
                .and_then(|old| old.heartbeat.as_ref())
                .map(|heartbeat| heartbeat.times().confirmation)
                .or(recent);
            Arc::new(ControlHeartbeat::new(interval, prior))
        });
        let heartbeat = control.heartbeat.clone();
        controls.insert(device.to_owned(), control);
        Ok(heartbeat)
    }

    /// 关闭匹配代次并保留告警确认期限，迟到的关闭不得移除新会话
    pub async fn close_control(&self, device: &str, generation: Uuid) {
        let mut controls = self.controls.lock().await;
        let Some(control) = controls
            .get(device)
            .filter(|control| control.generation == generation)
        else {
            return;
        };
        let deadline = control.heartbeat.as_ref().map_or_else(
            || {
                Deadline::after(Duration::from_secs(heartbeat_timeout_secs(
                    HEARTBEAT_DEFAULT_SECS,
                )))
            },
            |heartbeat| heartbeat.times().confirmation,
        );
        self.control_health().record_close(device, deadline);
        controls.remove(device);
    }

    pub async fn device_presence(&self, device: &str) -> DevicePresence {
        if let Some(since) = self.compat_online.connected_since(device) {
            return DevicePresence::Connected(since);
        }
        let controls = self.controls.lock().await;
        if let Some(control) = controls.get(device) {
            return control.heartbeat.as_ref().map_or(
                DevicePresence::Connected(control.connected_at),
                |heartbeat| heartbeat.presence(),
            );
        }
        let recent = self.control_health();
        recent
            .deadlines
            .get(device)
            .map_or(DevicePresence::Unobserved(recent.started_at), |deadline| {
                deadline.presence()
            })
    }

    fn control_health(&self) -> MutexGuard<'_, RecentDisconnects> {
        self.control_health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
