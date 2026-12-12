//! 按实例统计兼容客户端活动控制连接，重连交接时保留在线状态。
//!
//! author: xigexb
//! data: 2026-12-12T13:31:11+08:00
//! since: 0.0.2

use crate::control_health::RecentDisconnects;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, PoisonError},
};

#[derive(Clone, Copy)]
struct Connected {
    count: usize,
    since: i64,
}

pub struct CompatOnline {
    active: Arc<Mutex<HashMap<String, Connected>>>,
    recent: Arc<Mutex<RecentDisconnects>>,
}

/// 每个已完成认证的控制连接持有一个守卫，任务取消也会释放记录。
pub struct CompatOnlineGuard {
    active: Arc<Mutex<HashMap<String, Connected>>>,
    recent: Arc<Mutex<RecentDisconnects>>,
    id: String,
}

impl CompatOnline {
    /// 共用带容量上限的断线期限索引，设备告警可以正确观察兼容控制连接。
    pub(crate) fn new(recent: Arc<Mutex<RecentDisconnects>>) -> Self {
        Self {
            active: Arc::default(),
            recent,
        }
    }

    /// 在协议确认接纳控制连接后登记，工作连接和未验证的握手不计入在线。
    #[must_use]
    pub fn register(&self, id: &str) -> CompatOnlineGuard {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active
            .entry(id.to_owned())
            .or_insert_with(|| Connected {
                count: 0,
                since: tunnel_pki::now(),
            })
            .count += 1;
        CompatOnlineGuard {
            active: self.active.clone(),
            recent: self.recent.clone(),
            id: id.to_owned(),
        }
    }

    /// 返回此时在线的设备集合，供管理端合并各协议的状态。
    pub fn snapshot(&self) -> HashSet<String> {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active.keys().cloned().collect()
    }

    /// 返回当前连续在线的起始时间，供离线告警判定恢复时长。
    pub(crate) fn connected_since(&self, id: &str) -> Option<i64> {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .map(|entry| entry.since)
    }
}

impl Drop for CompatOnlineGuard {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(connection) = active.get_mut(&self.id) {
            connection.count -= 1;
            if connection.count > 0 {
                return;
            }
            active.remove(&self.id);
            self.recent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record_compat_close(&self.id);
        }
    }
}
