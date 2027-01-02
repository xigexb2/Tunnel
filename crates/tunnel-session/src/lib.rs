#![forbid(unsafe_code)]

//! 运行态交换状态只持有有界命令和待绑定通道

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::{Mutex, RwLock, watch};
use tunnel_pki::Issuer;
use tunnel_storage::Database;
use uuid::Uuid;

mod account_verification;
mod active_links;
mod activity;
mod bandwidth;
mod client_protocols;
mod compat_online;
mod control_health;
mod device_uses;
mod endpoint_ingress;
mod endpoint_port_status;
pub mod frp_proxies;
pub mod history;
mod managed_visitors;
pub mod metrics;
pub mod mqtt_runtime;
pub mod notification_metrics;
mod visitor_ports;
mod waf_runtime;
pub use managed_visitors::{VisitorLease, VisitorLife};
mod p2p;
mod route_lifecycle;
mod route_quota;
mod snapshot;
mod work;
pub use active_links::{
    ActiveLink, ActiveLinkFilter, ActiveLinkKind, ActiveLinkMetadata, ActiveLinkPage,
    ActiveLinkSnapshot, ActiveLinkUpdate, ActiveLinks, EndpointRouteMode,
};
pub use activity::{ActivityEvent, ActivityPhase, ActivityRecorder, NoopActivityRecorder};
pub use client_protocols::{ClientProtocol, ClientProtocols};
pub use compat_online::{CompatOnline, CompatOnlineGuard};
pub use control_health::{ControlHeartbeat, DevicePresence};
pub use device_uses::{DeviceDrain, DeviceUse};
pub use endpoint_ingress::{EndpointIngressLeases, EndpointIngressRoute};
pub use endpoint_port_status::EndpointPortStatusCache;
pub use p2p::{P2pFailedAttempt, P2pFailure, P2pMetrics, P2pPath, P2pProbePair, P2pProbeStage};
pub use route_lifecycle::{RouteUse, VisitorRoute};
pub use route_quota::RouteQuota;
pub use snapshot::{SnapshotError, SnapshotExchange};
pub use tunnel_protocol::relay_protocol::{RelayProtocol, RelayProtocols};
use tunnel_waf::{Engine as WafEngine, WafCatalog};
pub use visitor_ports::{VisitorPortError, VisitorPortExchange};
pub use work::{Bound, Control, Pending, ResourceSample, ResourceWindow, matches_provider};

type Routes = HashMap<String, HashMap<String, Route>>;

#[derive(Default)]
struct Route {
    cancel: watch::Sender<()>,
    admission: watch::Sender<()>,
    drains: Vec<route_lifecycle::Drain>,
    traffic: Arc<Traffic>,
    bandwidth: Arc<tunnel_transport::bandwidth::BandwidthLimiter>,
    visitors: HashMap<String, watch::Sender<()>>,
}

impl Route {
    fn metrics(&self) -> RouteMetrics {
        let traffic = &self.traffic;
        let read = |value: &AtomicU64| value.load(Ordering::Relaxed);
        RouteMetrics {
            active: read(&traffic.active),
            established: read(&traffic.established),
            failed: read(&traffic.failed),
            bytes_up: read(&traffic.bytes_up),
            bytes_down: read(&traffic.bytes_down),
            datagrams_up: read(&traffic.datagrams_up),
            datagrams_down: read(&traffic.datagrams_down),
            p2p: traffic.p2p.snapshot(),
            bandwidth: self.bandwidth.limits(),
        }
    }
}

/// 共享已认证设备、管理会话与映射运行状态，持久记录由数据库管理
pub struct State {
    pub db: Arc<Database>,
    pub issuer: Arc<Issuer>,
    pub domain_key_cipher: Option<Arc<tunnel_storage::DeviceKeyCipher>>,
    pub domain_certificates_changed: watch::Sender<()>,
    pub relay_protocols: RelayProtocols,
    pub mqtt_profiles: Arc<std::sync::RwLock<HashSet<String>>>,
    pub mqtt_runtime: mqtt_runtime::MqttRuntime,
    /// 专用 TCP 中继的空闲保活时间，单位为秒，零禁用保活
    pub relay_tcp_keepalive_secs: u16,
    /// 专用中继的接入或承载握手期限
    pub relay_handshake_timeout: std::time::Duration,
    /// 网关发出命令后等待提供端领取工作票据的期限
    pub relay_ticket_timeout: std::time::Duration,
    pub work_metrics: metrics::WorkMetrics,
    pub controls: Mutex<HashMap<String, Control>>,
    /// 当前认证 Endpoint 代次持有的公网入口授权。
    pub endpoint_ingress: EndpointIngressLeases,
    /// 已认证 Endpoint 的端口状态租约缓存。
    pub endpoint_port_status: EndpointPortStatusCache,
    pub client_protocols: ClientProtocols,
    /// 已认证且控制连接仍然存活的兼容客户端。
    pub compat_online: CompatOnline,
    /// 由 FRP 业务租约维护的已注册代理快照。
    pub frp_proxies: frp_proxies::FrpProxies,
    control_health: Arc<std::sync::Mutex<control_health::RecentDisconnects>>,
    pending: std::sync::Mutex<HashMap<Uuid, Pending>>,
    pub sessions: Arc<Mutex<HashMap<String, LoginSession>>>,
    pub login_gate: Arc<tokio::sync::Semaphore>,
    account_verification: Mutex<account_verification::Attempts>,
    pub account_traffic: RwLock<HashMap<String, Arc<Traffic>>>,
    pub active_links: ActiveLinks,
    /// 路由选择与变更共用读写门闩，授权检查和取消登记必须观察同一代配置
    pub mapping_gate: Arc<RwLock<()>>,
    pub p2p_enabled: AtomicBool,
    pub history: history::History,
    pub notification_metrics: notification_metrics::NotificationMetrics,
    /// WAF 规则库及入口作用域开关。
    pub waf_catalog: Arc<std::sync::RwLock<WafCatalog>>,
    /// 按业务作用域缓存已编译的主进程内 WAF 引擎。
    pub(crate) waf_engines: Arc<std::sync::RwLock<HashMap<String, waf_runtime::CachedEngine>>>,
    /// WAF 规则库的单调代次，防止旧编译任务回写新配置缓存。
    pub waf_revision: AtomicU64,
    /// 串行化 WAF 规则库的校验、持久化和内存替换。
    pub waf_update_gate: Mutex<()>,
    /// 限制规则编译任务并发，避免大量未缓存路由耗尽 blocking 线程。
    pub waf_compile_gate: Arc<tokio::sync::Semaphore>,
    /// WAF 持久集合目录，生产服务端将其绑定到数据目录下的 waf 子目录。
    pub waf_data_dir: Option<std::path::PathBuf>,
    device_uses: device_uses::DeviceUses,
    provider_bandwidth:
        RwLock<HashMap<String, Arc<tunnel_transport::bandwidth::ProviderBandwidth>>>,
    routes: Mutex<Routes>,
    route_quotas: RwLock<route_quota::RouteQuotas>,
}

impl State {
    /// 使用给定数据库和签发机构初始化空的运行状态
    pub fn new(db: Database, issuer: Arc<Issuer>) -> Self {
        let control_health = Arc::default();
        Self {
            db: Arc::new(db),
            issuer,
            domain_key_cipher: None,
            domain_certificates_changed: watch::Sender::new(()),
            relay_protocols: RelayProtocols::new(RelayProtocol::Wss),
            mqtt_profiles: Arc::default(),
            mqtt_runtime: mqtt_runtime::MqttRuntime::default(),
            relay_tcp_keepalive_secs: 0,
            relay_handshake_timeout: std::time::Duration::from_secs(5),
            relay_ticket_timeout: std::time::Duration::from_secs(8),
            work_metrics: metrics::WorkMetrics::default(),
            controls: Mutex::default(),
            endpoint_ingress: EndpointIngressLeases::default(),
            endpoint_port_status: EndpointPortStatusCache::default(),
            client_protocols: ClientProtocols::default(),
            compat_online: CompatOnline::new(Arc::clone(&control_health)),
            frp_proxies: Default::default(),
            control_health,
            pending: std::sync::Mutex::default(),
            sessions: Arc::default(),
            login_gate: Arc::new(tokio::sync::Semaphore::new(1)),
            account_verification: Mutex::default(),
            account_traffic: RwLock::default(),
            active_links: ActiveLinks::default(),
            mapping_gate: Arc::default(),
            p2p_enabled: AtomicBool::default(),
            history: history::History::default(),
            notification_metrics: notification_metrics::NotificationMetrics::default(),
            waf_catalog: Arc::new(std::sync::RwLock::new(WafCatalog::default())),
            waf_engines: Arc::new(std::sync::RwLock::new(HashMap::new())),
            waf_revision: AtomicU64::new(0),
            waf_update_gate: Mutex::new(()),
            waf_compile_gate: Arc::new(tokio::sync::Semaphore::new(2)),
            waf_data_dir: None,
            device_uses: device_uses::DeviceUses::default(),
            provider_bandwidth: RwLock::default(),
            routes: Mutex::default(),
            route_quotas: RwLock::default(),
        }
    }

    /// 使用指定的数据目录初始化运行状态和 WAF 持久集合目录。
    pub fn new_with_waf_data_dir(
        db: Database,
        issuer: Arc<Issuer>,
        data_dir: std::path::PathBuf,
    ) -> Self {
        let mut state = Self::new(db, issuer);
        state.waf_data_dir = Some(data_dir.join("waf"));
        state
    }

    /// 按公网路由的客户端和路由覆盖取得编译好的 WAF 引擎。
    pub async fn waf_engine_for_route(
        &self,
        route: &tunnel_storage::PublicRoute,
    ) -> anyhow::Result<Option<Arc<WafEngine>>> {
        waf_runtime::engine_for_route(self, route).await
    }

    /// 取得管理 Web 的专用 WAF 引擎。
    pub async fn waf_engine_for_management(&self) -> anyhow::Result<Option<Arc<WafEngine>>> {
        waf_runtime::engine_for_management(self).await
    }

    /// 在写入数据库前校验规则库能由主进程引擎编译。
    pub async fn validate_waf_catalog(&self, catalog: &WafCatalog) -> anyhow::Result<()> {
        waf_runtime::validate_catalog(self, catalog).await
    }

    /// 原子替换规则库并清空旧作用域引擎缓存。
    pub fn replace_waf_catalog(&self, catalog: WafCatalog) -> anyhow::Result<()> {
        waf_runtime::replace_catalog(self, catalog)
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
    pub async fn stop_device(&self, device: &str) -> DeviceDrain {
        let mut controls = self.controls.lock().await;
        // 与控制登记共用临界区，避免撤销旧信号后误删刚登记的新一代控制连接。
        let drain = self.device_uses.revoke(device);
        controls.remove(device);
        self.pending().retain(|_, work| work.device != device);
        drain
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

    /// 仅返回当前账号已访问过的路径，无流量的映射由调用方显示零值。
    pub async fn route_metrics(&self, owner: &str) -> Vec<(String, RouteMetrics)> {
        let routes = self.routes.lock().await;
        routes
            .get(owner)
            .into_iter()
            .flatten()
            .map(|(path, route)| (path.clone(), route.metrics()))
            .collect()
    }

    /// 读取同一账号的一条映射，避免诊断请求扫描其他映射。
    pub async fn route_metric(&self, owner: &str, path: &str) -> Option<RouteMetrics> {
        Some(self.routes.lock().await.get(owner)?.get(path)?.metrics())
    }

    /// 返回最近一次完成的直连或回落状态。没有观测时不推断恢复。
    pub async fn p2p_fallback_health(&self, owner: &str, path: &str) -> Option<bool> {
        let routes = self.routes.lock().await;
        let traffic = &routes.get(owner)?.get(path)?.traffic;
        traffic
            .p2p
            .last_path()
            .map(|path| matches!(path, P2pPath::Relay))
    }

    /// 将数据库中的 Endpoint 登记信息叠加当前认证控制连接和入口租约。
    /// 存储层只负责登记数据，运行态状态由会话层统一提供，避免管理台把
    /// 在线 Endpoint 永远显示为离线。
    pub async fn endpoint_runtime_nodes(
        &self,
        mut nodes: Vec<tunnel_storage::EndpointNode>,
    ) -> Vec<tunnel_storage::EndpointNode> {
        let controls = self.controls.lock().await;
        let runtime = nodes
            .iter()
            .filter_map(|node| {
                let control = controls.get(&node.id)?;
                let endpoint = control
                    .profile
                    .as_deref()
                    .is_some_and(tunnel_protocol::device_profile::DeviceProfile::is_endpoint);
                endpoint.then_some((
                    node.id.clone(),
                    (
                        control.snapshots.is_some(),
                        control.p2p,
                        control.proxy_protocol,
                        control.udp_session,
                    ),
                ))
            })
            .collect::<std::collections::HashMap<_, _>>();
        drop(controls);
        for node in &mut nodes {
            let Some((config_snapshot, p2p, proxy_protocol, udp_session)) =
                runtime.get(&node.id).copied()
            else {
                continue;
            };
            if !node.enabled
                || !matches!(
                    self.device_presence(&node.id).await,
                    DevicePresence::Connected(_)
                )
            {
                continue;
            }
            node.status = "online";
            let statuses = self.endpoint_port_status.snapshot(&node.id).await;
            node.active_listeners = statuses
                .values()
                .filter(|usage| matches!(usage, tunnel_protocol::endpoint_port_status::Usage::Used))
                .count() as u32;
            node.active_connections = self.active_links.count_endpoint(&node.id) as u32;
            node.capabilities = [
                (config_snapshot, "config_snapshot"),
                (p2p, "p2p"),
                (proxy_protocol, "proxy_protocol"),
                (udp_session, "udp_session"),
            ]
            .into_iter()
            .filter_map(|(enabled, name)| enabled.then_some(name.to_owned()))
            .collect();
        }
        nodes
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
    pub p2p: P2pMetrics,
    pub bandwidth: tunnel_protocol::bandwidth::BandwidthLimits,
}

/// 绑定账号修订号和单调时钟期限的管理会话
pub struct LoginSession {
    pub username: String,
    pub revision: i64,
    pub expires: Instant,
    /// 二次验证签发的证书下载窗口，无值时须重新验证
    pub certificate_download_until: Option<Instant>,
}

/// 进程内累计数据面计数，按数据流共享，读数可来自不同时刻
#[derive(Default)]
pub struct Traffic {
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    /// 进程生命周期内累计上行字节，不参与历史采集交换。
    pub lifetime_bytes_up: AtomicU64,
    /// 进程生命周期内累计下行字节，不参与历史采集交换。
    pub lifetime_bytes_down: AtomicU64,
    pub udp_active: AtomicU64,
    pub datagrams_up: AtomicU64,
    pub datagrams_down: AtomicU64,
    pub active: AtomicU64,
    pub established: AtomicU64,
    pub failed: AtomicU64,
    p2p: p2p::P2pObservation,
}

impl Traffic {
    /// 记录一段已经通过安全策略的业务数据，同时保留当前采样值和累计值。
    pub fn record_bytes(&self, len: usize, upload: bool, udp: bool) {
        let (bytes, lifetime, datagrams) = if upload {
            (&self.bytes_up, &self.lifetime_bytes_up, &self.datagrams_up)
        } else {
            (
                &self.bytes_down,
                &self.lifetime_bytes_down,
                &self.datagrams_down,
            )
        };
        let amount = len as u64;
        bytes.fetch_add(amount, Ordering::Relaxed);
        lifetime.fetch_add(amount, Ordering::Relaxed);
        if udp {
            datagrams.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 记录已建立连接，并在返回的守卫释放时减少活跃计数
    pub fn track_session(&self) -> ActiveSession<'_> {
        self.established.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);
        ActiveSession(&self.active)
    }

    /// 登记活动 UDP 会话，其守卫与通用连接守卫各维护自己的计数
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
