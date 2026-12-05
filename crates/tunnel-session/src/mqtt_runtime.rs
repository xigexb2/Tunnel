//! 汇总当前网关各 MQTT 中继的设备运行状态。

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

/// 网关与 Broker 及设备建立 MQTT 控制连接的观测阶段。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MqttStage {
    BrokerConnection,
    BootstrapSubscription,
    WaitingForPeer,
    DeviceTls,
    DeviceAuthorization,
    SessionTopics,
    ControlHandshake,
    Connected,
}

impl MqttStage {
    /// 返回管理 API 使用的阶段标识。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BrokerConnection => "broker_connection",
            Self::BootstrapSubscription => "bootstrap_subscription",
            Self::WaitingForPeer => "waiting_for_peer",
            Self::DeviceTls => "device_tls",
            Self::DeviceAuthorization => "device_authorization",
            Self::SessionTopics => "session_topics",
            Self::ControlHandshake => "control_handshake",
            Self::Connected => "disconnected",
        }
    }
}

#[derive(Clone, Copy)]
struct EventTime {
    instant: Instant,
    unix_seconds: i64,
}

impl EventTime {
    fn now() -> Self {
        Self {
            instant: Instant::now(),
            unix_seconds: tunnel_pki::now(),
        }
    }
}

struct Observation {
    stage: MqttStage,
    retrying: bool,
    observed: EventTime,
    connected: Option<EventTime>,
    failure: Option<(MqttStage, EventTime)>,
}

/// 单个 MQTT 桥接任务的观测句柄。
#[derive(Clone)]
pub struct MqttPeerActivity(Arc<Mutex<Observation>>);

impl MqttPeerActivity {
    /// 进入下一阶段，并在控制就绪后记录最近一次连接成功时间。
    pub fn advance(&self, stage: MqttStage) {
        let mut entry = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entry.stage = stage;
        entry.retrying = false;
        entry.observed = EventTime::now();
        if stage == MqttStage::Connected {
            entry.connected = Some(entry.observed);
        }
    }

    /// 会话结束后记录所处阶段。成功建立过的会话结束记为断开。
    pub fn retry(&self) {
        let mut entry = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entry.retrying = true;
        entry.observed = EventTime::now();
        entry.failure = Some((entry.stage, entry.observed));
    }
}

type Profiles = HashMap<String, HashMap<String, MqttPeerActivity>>;

/// 仅跟踪当前桥接任务，删除绑定时回收对应记录。
#[derive(Clone, Default)]
pub struct MqttRuntime(Arc<Mutex<Profiles>>);

/// 随桥接任务结束自动从当前中继列表移除设备。
pub struct MqttPeerRegistration {
    registry: MqttRuntime,
    profile: String,
    device: String,
    activity: MqttPeerActivity,
}

impl MqttPeerRegistration {
    /// 返回供连接任务记录阶段的句柄。
    pub fn activity(&self) -> MqttPeerActivity {
        self.activity.clone()
    }
}

impl Drop for MqttPeerRegistration {
    fn drop(&mut self) {
        let mut profiles = self
            .registry
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(devices) = profiles.get_mut(&self.profile) else {
            return;
        };
        if devices
            .get(&self.device)
            .is_some_and(|current| Arc::ptr_eq(&current.0, &self.activity.0))
        {
            devices.remove(&self.device);
        }
        if devices.is_empty() {
            profiles.remove(&self.profile);
        }
    }
}

/// 单个 MQTT 中继的运行状态汇总，不含设备标识与凭据。
#[derive(Default)]
pub struct MqttRelayActivity {
    pub online_devices: usize,
    pub waiting_devices: usize,
    pub connecting_devices: usize,
    pub retrying_devices: usize,
    pub last_connected_at: Option<i64>,
    pub last_failure: Option<(MqttStage, i64)>,
    pub observed_at: Option<i64>,
}

impl MqttRuntime {
    /// 登记一个桥接任务，旧任务无法覆盖此任务的状态。
    pub fn register(&self, profile: &str, device: &str) -> MqttPeerRegistration {
        let activity = MqttPeerActivity(Arc::new(Mutex::new(Observation {
            stage: MqttStage::BrokerConnection,
            retrying: false,
            observed: EventTime::now(),
            connected: None,
            failure: None,
        })));
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(profile.to_owned())
            .or_default()
            .insert(device.to_owned(), activity.clone());
        MqttPeerRegistration {
            registry: self.clone(),
            profile: profile.to_owned(),
            device: device.to_owned(),
            activity,
        }
    }

    /// 按中继汇总设备状态，时钟调整不影响最近事件的选择。
    pub fn relay_activity(&self, profile: &str) -> MqttRelayActivity {
        let profiles = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut summary = MqttRelayActivity::default();
        let Some(devices) = profiles.get(profile) else {
            return summary;
        };
        let mut observed: Option<EventTime> = None;
        let mut connected: Option<EventTime> = None;
        let mut failure: Option<(MqttStage, EventTime)> = None;
        for activity in devices.values() {
            let entry = activity.0.lock().unwrap_or_else(PoisonError::into_inner);
            match (entry.retrying, entry.stage) {
                (true, _) => summary.retrying_devices += 1,
                (false, MqttStage::Connected) => summary.online_devices += 1,
                (false, MqttStage::WaitingForPeer) => summary.waiting_devices += 1,
                (false, _) => summary.connecting_devices += 1,
            }
            if observed.is_none_or(|time| time.instant < entry.observed.instant) {
                observed = Some(entry.observed);
            }
            if let Some(latest) = entry.connected
                && connected.is_none_or(|time| time.instant < latest.instant)
            {
                connected = Some(latest);
            }
            if let Some((stage, latest)) = entry.failure
                && failure.is_none_or(|(_, time)| time.instant < latest.instant)
            {
                failure = Some((stage, latest));
            }
        }
        summary.observed_at = observed.map(|value| value.unix_seconds);
        summary.last_connected_at = connected.map(|value| value.unix_seconds);
        summary.last_failure = failure.map(|(stage, time)| (stage, time.unix_seconds));
        summary
    }
}
