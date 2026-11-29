//! 每台设备的在途连接共享一个吊销信号，最后一个连接退出时回收索引。

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError, Weak},
};
use tokio::sync::watch;

type Entries = Mutex<HashMap<Arc<str>, Weak<Signal>>>;

#[derive(Default)]
pub(crate) struct DeviceUses(Arc<Entries>);

/// 在确认持久授权前登记，避免连接错过并发提交的吊销。
#[derive(Clone)]
pub struct DeviceUse(Arc<Signal>);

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
        if let Some(sender) = entries.get(device).and_then(Weak::upgrade) {
            return DeviceUse(sender);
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

    pub(crate) fn revoke(&self, device: &str) {
        let signal = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(device)
            .and_then(Weak::upgrade);
        if let Some(signal) = signal {
            signal.revoked.send_replace(true);
        }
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
