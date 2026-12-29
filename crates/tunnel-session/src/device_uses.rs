//! 同设备的在途连接共享吊销信号，最后一个连接退出时回收索引。

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, PoisonError, Weak},
};
use tokio::sync::watch;

type Entries = Mutex<HashMap<Arc<str>, Weak<Signal>>>;

#[derive(Default)]
pub(crate) struct DeviceUses(Arc<Entries>);

/// 在确认持久授权前登记，避免连接错过并发提交的吊销。
#[derive(Clone)]
pub struct DeviceUse(Arc<Signal>);

/// 仅观察已撤销的这一代引用。后续重连使用新信号，不会延迟旧会话回收。
pub struct DeviceDrain(Option<watch::Receiver<bool>>);

impl DeviceDrain {
    /// 所有旧控制、工作流和转发持有者退出后，最后一个发送端随信号销毁。
    pub async fn wait(self) {
        if let Some(mut revoked) = self.0 {
            while revoked.changed().await.is_ok() {}
        }
    }
}

struct Signal {
    device: Arc<str>,
    entries: Weak<Entries>,
    revoked: watch::Sender<bool>,
}

impl Drop for Signal {
    fn drop(&mut self) {
        let Some(entries) = self.entries.upgrade() else {
            return;
        };
        let mut entries = entries.lock().unwrap_or_else(PoisonError::into_inner);
        // 同设备可能已经登记了新连接，不能删除替换后的信号。
        if entries
            .get(&self.device)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
        {
            entries.remove(&self.device);
        }
    }
}

impl DeviceUses {
    pub(crate) fn register(&self, device: &str) -> DeviceUse {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(signal) = entries.get(device).and_then(Weak::upgrade) {
            return DeviceUse(signal);
        }
        let device = Arc::<str>::from(device);
        let signal = Arc::new(Signal {
            device: device.clone(),
            entries: Arc::downgrade(&self.0),
            revoked: watch::Sender::new(false),
        });
        entries.insert(device, Arc::downgrade(&signal));
        DeviceUse(signal)
    }

    pub(crate) fn revoke(&self, device: &str) -> DeviceDrain {
        let signal = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(device)
            .and_then(|entry| entry.upgrade());
        DeviceDrain(signal.map(|signal| {
            signal.revoked.send_replace(true);
            signal.revoked.subscribe()
        }))
    }
}

impl DeviceUse {
    pub fn is_revoked(&self) -> bool {
        *self.0.revoked.borrow()
    }

    pub async fn cancelled(&self) {
        let _ = self
            .0
            .revoked
            .subscribe()
            .wait_for(|revoked| *revoked)
            .await;
    }
}

impl crate::State {
    /// 账号撤权时批量关闭所属设备会话和未领取票据。
    pub async fn stop_devices(&self, devices: &[String]) {
        if devices.is_empty() {
            return;
        }
        let devices: HashSet<&str> = devices.iter().map(String::as_str).collect();
        let mut controls = self.controls.lock().await;
        for device in &devices {
            self.device_uses.revoke(device);
            controls.remove(*device);
        }
        self.pending()
            .retain(|_, work| !devices.contains(work.device.as_str()));
    }
}
