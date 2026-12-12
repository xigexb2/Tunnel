//! 按受管 FRP 客户端归集正在运行的代理，随业务租约同步回收。
//!
//! author: xigexb
//! data: 2026-12-12T13:35:12+08:00
//! since: 0.0.2

use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, PoisonError},
};

/// 仅包含客户端详情可公开的注册结果，私有代理可以没有公开地址。
#[derive(Clone, Serialize)]
pub struct FrpProxy {
    pub name: String,
    pub proxy_type: String,
    pub remote_addr: String,
}

type Registrations = HashMap<String, BTreeMap<String, Arc<FrpProxy>>>;

#[derive(Default)]
pub struct FrpProxies {
    entries: Arc<Mutex<Registrations>>,
}

/// 由业务任务持有，关闭、吊销、监听异常退出时均释放快照。
pub struct FrpProxyLease {
    entries: Arc<Mutex<Registrations>>,
    device: String,
    proxy: Arc<FrpProxy>,
}

impl FrpProxies {
    /// 登记已经成功获取路由或监听端口的代理。
    #[must_use]
    pub fn register(&self, device: &str, proxy: FrpProxy) -> FrpProxyLease {
        let proxy = Arc::new(proxy);
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .entry(device.to_owned())
            .or_default()
            .insert(proxy.name.clone(), proxy.clone());
        FrpProxyLease {
            entries: self.entries.clone(),
            device: device.to_owned(),
            proxy,
        }
    }

    /// 按代理名称稳定排序，返回指定设备的运行快照。
    pub fn snapshot(&self, device: &str) -> Vec<FrpProxy> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(device)
            .into_iter()
            .flat_map(|proxies| proxies.values())
            .map(|proxy| proxy.as_ref().clone())
            .collect()
    }
}

impl Drop for FrpProxyLease {
    fn drop(&mut self) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(proxies) = entries.get_mut(&self.device) else {
            return;
        };
        // 新一代会话重新注册同名代理时，旧任务的结束只撤销旧租约。
        if proxies
            .get(&self.proxy.name)
            .is_some_and(|current| Arc::ptr_eq(current, &self.proxy))
        {
            proxies.remove(&self.proxy.name);
            if proxies.is_empty() {
                entries.remove(&self.device);
            }
        }
    }
}
