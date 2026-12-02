//! 同设备、同证书的在途连接共享吊销信号，最后一个连接退出时回收索引。

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, PoisonError, Weak},
};
use tokio::sync::watch;

type Certificates = HashMap<Arc<str>, Weak<Signal>>;
type Entries = Mutex<HashMap<Arc<str>, Certificates>>;

#[derive(Default)]
pub(crate) struct DeviceUses(Arc<Entries>);

/// 在确认持久授权前登记，避免连接错过并发提交的吊销。
#[derive(Clone)]
pub struct DeviceUse(Arc<Signal>);

struct Signal {
    device: Arc<str>,
    certificate: Arc<str>,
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
        if let Some(certificates) = entries.get_mut(&self.device) {
            if certificates
                .get(&self.certificate)
                .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
            {
                certificates.remove(&self.certificate);
            }
            if certificates.is_empty() {
                entries.remove(&self.device);
            }
        }
    }
}

impl DeviceUses {
    pub(crate) fn register(&self, device: &str, certificate: &str) -> DeviceUse {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sender) = entries
            .get(device)
            .and_then(|certificates| certificates.get(certificate))
            .and_then(Weak::upgrade)
        {
            return DeviceUse(sender);
        }
        let device = Arc::<str>::from(device);
        let certificates = entries.entry(device.clone()).or_default();
        let certificate = Arc::<str>::from(certificate);
        let signal = Arc::new(Signal {
            device,
            certificate: certificate.clone(),
            entries: Arc::downgrade(&self.0),
            revoked: watch::Sender::new(false),
        });
        certificates.insert(certificate, Arc::downgrade(&signal));
        DeviceUse(signal)
    }

    pub(crate) fn revoke(&self, device: &str) {
        let certificates = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(device);
        for signal in certificates
            .into_iter()
            .flat_map(HashMap::into_values)
            .filter_map(|signal| signal.upgrade())
        {
            signal.revoked.send_replace(true);
        }
    }

    pub(crate) fn revoke_certificate(&self, device: &str, certificate: &str) {
        let signal = {
            let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(certificates) = entries.get_mut(device) else {
                return;
            };
            let signal = certificates
                .remove(certificate)
                .and_then(|entry| entry.upgrade());
            if certificates.is_empty() {
                entries.remove(device);
            }
            signal
        };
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
