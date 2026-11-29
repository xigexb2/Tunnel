#![forbid(unsafe_code)]

//! 运行态交换状态只持有有界命令和待绑定通道

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot, watch};
use tunnel_pki::Issuer;
use tunnel_protocol::Response;
use tunnel_storage::Database;
use tunnel_storage::Device;
use tunnel_transport::Socket;
use uuid::Uuid;

mod device_uses;
pub mod history;
pub use device_uses::DeviceUse;

type Routes = HashMap<String, HashMap<String, Route>>;

#[derive(Default)]
struct Route {
    cancel: watch::Sender<()>,
    traffic: Arc<Traffic>,
    visitors: HashMap<String, watch::Sender<()>>,
}

/// 单设备撤销与整条映射停用分别通知已有会话。
#[derive(Clone)]
pub struct VisitorRoute {
    route: watch::Receiver<()>,
    visitor: watch::Receiver<()>,
}

impl VisitorRoute {
    /// 检查持有的映射及设备授权是否仍有效，不消费取消信号。
    pub fn is_current(&self) -> bool {
        matches!(self.route.has_changed(), Ok(false))
            && matches!(self.visitor.has_changed(), Ok(false))
    }

    pub async fn cancelled(&mut self) {
        tokio::select! {
            _ = self.route.changed() => (),
            _ = self.visitor.changed() => (),
        }
    }
}

pub struct State {
    pub db: Database,
    pub issuer: Arc<Issuer>,
    pub controls: Mutex<HashMap<String, Control>>,
    pending: std::sync::Mutex<HashMap<Uuid, Pending>>,
    pub sessions: Mutex<HashMap<String, LoginSession>>,
    pub login_gate: tokio::sync::Semaphore,
    pub account_traffic: RwLock<HashMap<String, Arc<Traffic>>>,
    pub mapping_gate: Arc<RwLock<()>>,
    pub p2p_enabled: AtomicBool,
    pub history: history::History,
    device_uses: device_uses::DeviceUses,
    routes: Mutex<Routes>,
}

impl State {
    pub fn new(db: Database, issuer: Arc<Issuer>) -> Self {
        Self {
            db,
            issuer,
            controls: Mutex::default(),
            pending: std::sync::Mutex::default(),
            sessions: Mutex::default(),
            login_gate: tokio::sync::Semaphore::new(1),
            account_traffic: RwLock::default(),
            mapping_gate: Arc::default(),
            p2p_enabled: AtomicBool::default(),
            history: history::History::default(),
            device_uses: device_uses::DeviceUses::default(),
            routes: Mutex::default(),
        }
    }

    /// 票据锁只保护内存索引，不跨异步等待。
    pub fn pending(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Pending>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 调用方登记后须读取持久吊销状态。
    pub fn register_device_use(&self, device: &str) -> DeviceUse {
        self.device_uses.register(device)
    }

    /// 持久提交吊销后终止同设备的控制连接及未领取票据。
    pub async fn stop_device(&self, device: &str) {
        self.device_uses.revoke(device);
        let mut controls = self.controls.lock().await;
        controls.remove(device);
        self.pending().retain(|_, work| work.device != device);
    }

    /// 在建连时取一次账户计数器，数据帧不访问共享索引。
    pub async fn traffic(&self, owner: &str) -> Arc<Traffic> {
        if let Some(traffic) = self.account_traffic.read().await.get(owner) {
            return traffic.clone();
        }
        self.account_traffic
            .write()
            .await
            .entry(owner.to_owned())
            .or_default()
            .clone()
    }

    /// 持有映射读锁时登记连接，并获取该映射的计数器。
    pub async fn watch_route(
        &self,
        owner: &str,
        path: &str,
    ) -> (watch::Receiver<()>, Arc<Traffic>) {
        let mut routes = self.routes.lock().await;
        let route = routes
            .entry(owner.to_owned())
            .or_default()
            .entry(path.to_owned())
            .or_default();
        (route.cancel.subscribe(), route.traffic.clone())
    }

    /// 持有映射读锁时登记已认证访问设备，避免错过刚提交的撤销。
    pub async fn watch_visitor_route(
        &self,
        owner: &str,
        path: &str,
        device: &str,
    ) -> (VisitorRoute, Arc<Traffic>) {
        let mut routes = self.routes.lock().await;
        let route = routes
            .entry(owner.to_owned())
            .or_default()
            .entry(path.to_owned())
            .or_default();
        if !route.visitors.contains_key(device) {
            route
                .visitors
                .retain(|_, sender| sender.receiver_count() != 0);
        }
        let visitor = route
            .visitors
            .entry(device.to_owned())
            .or_default()
            .subscribe();
        (
            VisitorRoute {
                route: route.cancel.subscribe(),
                visitor,
            },
            route.traffic.clone(),
        )
    }

    /// 仅结束被撤销设备的存量会话，同一映射的其他访问设备继续运行。
    pub async fn stop_visitor_route(&self, owner: &str, path: &str, device: &str) {
        if let Some(route) = self
            .routes
            .lock()
            .await
            .get_mut(owner)
            .and_then(|routes| routes.get_mut(path))
        {
            route.visitors.remove(device);
        }
    }

    /// 停用仅中止已登记的连接，同一路径重新启用后继续累计。
    pub async fn stop_route(&self, owner: &str, path: &str) {
        self.stop_routes(owner, [path]).await;
    }

    /// 在同一临界区内撤销一组映射的连接。
    pub async fn stop_routes<'a>(&self, owner: &str, paths: impl IntoIterator<Item = &'a str>) {
        let routes = self.routes.lock().await;
        if let Some(routes) = routes.get(owner) {
            for path in paths {
                if let Some(route) = routes.get(path) {
                    route.cancel.send_replace(());
                    route.traffic.clear_p2p_path();
                }
            }
        }
    }

    /// 删除映射时释放统计。同名新映射从零开始。
    pub async fn forget_route(&self, owner: &str, path: &str) {
        let mut routes = self.routes.lock().await;
        if let Some(by_path) = routes.get_mut(owner) {
            by_path.remove(path);
            if by_path.is_empty() {
                routes.remove(owner);
            }
        }
    }

    /// 仅返回当前账号已访问过的路径，无流量的映射由调用方显示零值。
    pub async fn route_metrics(&self, owner: &str) -> Vec<(String, RouteMetrics)> {
        let routes = self.routes.lock().await;
        routes
            .get(owner)
            .into_iter()
            .flatten()
            .map(|(path, route)| {
                let traffic = &route.traffic;
                let read = |value: &AtomicU64| value.load(Ordering::Relaxed);
                (
                    path.clone(),
                    RouteMetrics {
                        active: read(&traffic.active),
                        established: read(&traffic.established),
                        failed: read(&traffic.failed),
                        bytes_up: read(&traffic.bytes_up),
                        bytes_down: read(&traffic.bytes_down),
                        datagrams_up: read(&traffic.datagrams_up),
                        datagrams_down: read(&traffic.datagrams_down),
                        p2p_active: read(&traffic.p2p_active),
                        p2p_established: read(&traffic.p2p_established),
                        p2p_failed: read(&traffic.p2p_failed),
                    },
                )
            })
            .collect()
    }

    /// 返回最近一次完成的直连或回落状态。没有观测时不推断恢复。
    pub async fn p2p_fallback_health(&self, owner: &str, path: &str) -> Option<bool> {
        let routes = self.routes.lock().await;
        let traffic = &routes.get(owner)?.get(path)?.traffic;
        match traffic.p2p_fallback.load(Ordering::Relaxed) & 3 {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        }
    }
}

pub struct RouteMetrics {
    pub active: u64,
    pub established: u64,
    pub failed: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub datagrams_up: u64,
    pub datagrams_down: u64,
    pub p2p_active: u64,
    pub p2p_established: u64,
    pub p2p_failed: u64,
}

pub struct LoginSession {
    pub username: String,
    pub expires: Instant,
}

#[derive(Default)]
pub struct Traffic {
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub udp_active: AtomicU64,
    pub datagrams_up: AtomicU64,
    pub datagrams_down: AtomicU64,
    pub active: AtomicU64,
    pub established: AtomicU64,
    pub failed: AtomicU64,
    p2p_active: AtomicU64,
    p2p_established: AtomicU64,
    p2p_failed: AtomicU64,
    p2p_fallback: AtomicU64,
}

impl Traffic {
    /// 低两位保存接入结果，高位标识映射授权代次。
    pub fn p2p_path_generation(&self) -> u64 {
        self.p2p_fallback.load(Ordering::Relaxed) & !3
    }

    /// 只接收已提交的直连或已确认就绪的中继结果。
    pub fn record_p2p_path(&self, generation: u64, fallback: bool) {
        let result = if fallback { 2 } else { 1 };
        let _ = self
            .p2p_fallback
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |state| {
                (state & !3 == generation).then_some(generation | result)
            });
    }

    fn clear_p2p_path(&self) {
        let _ = self
            .p2p_fallback
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |state| {
                Some((state & !3).wrapping_add(4))
            });
    }

    pub fn track_p2p(&self) -> ActiveSession<'_> {
        self.p2p_established.fetch_add(1, Ordering::Relaxed);
        self.p2p_active.fetch_add(1, Ordering::Relaxed);
        ActiveSession(&self.p2p_active)
    }

    pub fn record_p2p_failure(&self) {
        self.p2p_failed.fetch_add(1, Ordering::Relaxed);
    }
    pub fn track_session(&self) -> ActiveSession<'_> {
        self.established.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);
        ActiveSession(&self.active)
    }

    pub fn track_udp(&self) -> ActiveSession<'_> {
        self.udp_active.fetch_add(1, Ordering::Relaxed);
        ActiveSession(&self.udp_active)
    }

    pub fn record_failed_attempt(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }
}

/// 连接关闭、异常或任务取消时减去对应会话。
pub struct ActiveSession<'a>(&'a AtomicU64);

impl Drop for ActiveSession<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct Control {
    pub generation: Uuid,
    pub commands: mpsc::Sender<Response>,
    pub certificate: String,
    pub identity_generation: i64,
    pub udp_session: bool,
    pub p2p: bool,
}

pub struct Pending {
    pub device: String,
    pub control_generation: Uuid,
    pub ready: oneshot::Sender<Bound>,
}

pub struct Bound {
    pub socket: Socket,
    pub expires: i64,
    pub device_use: DeviceUse,
}

pub fn matches_provider(ticket: &Pending, device: &Device, generation: Option<Uuid>) -> bool {
    ticket.device == device.id && generation == Some(ticket.control_generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_requires_matching_provider_and_control_generation() {
        let generation = Uuid::new_v4();
        let (ready, _) = oneshot::channel();
        let pending = Pending {
            device: "a".into(),
            control_generation: generation,
            ready,
        };
        let mut device = Device {
            id: "b".into(),
            label: "设备".into(),
            role: "provider".into(),
            rotate: 0,
        };
        assert!(!matches_provider(&pending, &device, Some(generation)));
        device.id = "a".into();
        assert!(!matches_provider(&pending, &device, Some(Uuid::new_v4())));
        assert!(matches_provider(&pending, &device, Some(generation)));
    }
}
