//! 管理单条业务连接的可观测状态、停止信号和动态限速

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::watch;
use tunnel_transport::bandwidth::{DeviceBandwidthLimits, ProviderBandwidth};
use uuid::Uuid;

use crate::history::now_ms;
use crate::{ActivityEvent, ActivityPhase, ActivityRecorder};

mod link;
mod model;
pub use model::{
    ActiveLinkFilter, ActiveLinkKind, ActiveLinkMetadata, ActiveLinkPage, ActiveLinkSnapshot,
    ActiveLinkUpdate, EndpointRouteMode,
};

const CAPACITY: usize = 65_536;

/// 按账号维护倒序分页索引，数据转发期间只访问活动守卫中的原子计数
pub struct ActiveLinks {
    registry: Arc<Mutex<Registry>>,
    recorder: Arc<Mutex<Arc<dyn ActivityRecorder>>>,
}

impl Default for ActiveLinks {
    fn default() -> Self {
        Self {
            registry: Arc::new(Mutex::new(Registry::default())),
            recorder: Arc::new(Mutex::new(crate::activity::noop())),
        }
    }
}

#[derive(Default)]
pub(super) struct Registry {
    next: u64,
    entries: HashMap<Uuid, Arc<Entry>>,
    owners: HashMap<String, BTreeMap<u64, Arc<Entry>>>,
}

struct Entry {
    id: Uuid,
    order: u64,
    metadata: ActiveLinkMetadata,
    started_at_ms: i64,
    started: Instant,
    established_at_ms: std::sync::atomic::AtomicI64,
    active_ms: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    datagrams_up: AtomicU64,
    datagrams_down: AtomicU64,
    bandwidth: ProviderBandwidth,
    bandwidth_change: watch::Sender<DeviceBandwidthLimits>,
    close: watch::Sender<bool>,
    route_mode: std::sync::RwLock<Option<EndpointRouteMode>>,
    recorder: Arc<dyn ActivityRecorder>,
}

/// 由业务转发任务持有至其结束，正常关闭、异常和取消均移除对应记录
pub struct ActiveLink {
    registry: Weak<Mutex<Registry>>,
    entry: Arc<Entry>,
}

impl ActiveLinks {
    /// 统计当前承担指定 Endpoint 入口的活动链路数量。
    pub fn count_endpoint(&self, endpoint_id: &str) -> usize {
        let registry = lock(&self.registry);
        registry
            .entries
            .values()
            .filter(|entry| entry.metadata.endpoint_id.as_deref() == Some(endpoint_id))
            .count()
    }

    /// 容量满时让调用方继续转发，待已登记连接退出后自动恢复记录新连接
    pub fn register(&self, metadata: ActiveLinkMetadata) -> Option<ActiveLink> {
        let id = Uuid::new_v4();
        let mut registry = lock(&self.registry);
        if registry.entries.len() >= CAPACITY || registry.entries.contains_key(&id) {
            return None;
        }
        let order = registry.next;
        registry.next = order.checked_add(1)?;
        let recorder = self
            .recorder
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let entry = Arc::new(Entry {
            id,
            order,
            metadata,
            started_at_ms: now_ms(),
            started: Instant::now(),
            established_at_ms: std::sync::atomic::AtomicI64::new(-1),
            active_ms: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            datagrams_up: AtomicU64::new(0),
            datagrams_down: AtomicU64::new(0),
            bandwidth: ProviderBandwidth::default(),
            bandwidth_change: watch::Sender::new(DeviceBandwidthLimits::default()),
            close: watch::Sender::new(false),
            route_mode: std::sync::RwLock::new(None),
            recorder,
        });
        registry
            .owners
            .entry(entry.metadata.owner.clone())
            .or_default()
            .insert(order, Arc::clone(&entry));
        registry.entries.insert(id, Arc::clone(&entry));
        let link = ActiveLink {
            registry: Arc::downgrade(&self.registry),
            entry,
        };
        drop(registry);
        crate::metrics::communication::opening();
        link.emit(ActivityPhase::Opened, None);
        Some(link)
    }

    /// 替换活动记录接收端，替换后新连接使用新的接收端。
    pub fn set_recorder(&self, recorder: Arc<dyn ActivityRecorder>) {
        *self.recorder.lock().unwrap_or_else(PoisonError::into_inner) = recorder;
    }

    /// 记录未建立连接的安全组拦截事件。
    pub fn record_blocked(&self, metadata: ActiveLinkMetadata, rule: Option<String>) {
        let now = now_ms();
        let id = Uuid::new_v4();
        let event = ActivityEvent {
            id,
            phase: ActivityPhase::Blocked,
            owner: metadata.owner,
            path: metadata.path,
            kind: metadata.kind,
            transport: metadata.transport,
            peer: metadata.peer,
            provider: metadata.provider,
            visitor: metadata.visitor,
            target: metadata.target,
            public_route: metadata.public_route,
            endpoint_id: metadata.endpoint_id,
            endpoint_path: metadata.endpoint_path,
            route_mode: None,
            happened_at_ms: now,
            started_at_ms: now,
            established_at_ms: None,
            disconnected_at_ms: Some(now),
            duration_ms: Some(0),
            bytes_up: 0,
            bytes_down: 0,
            datagrams_up: 0,
            datagrams_down: 0,
            security_action: Some("deny".to_owned()),
            security_rule: rule,
            close_reason: Some("security_group_denied".to_owned()),
        };
        let recorder = self
            .recorder
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        crate::metrics::communication::blocked();
        recorder.record(event);
    }

    /// 仅克隆本页的记录引用，锁外读取动态指标并组装返回结果
    pub fn page(
        &self,
        owner: &str,
        filter: ActiveLinkFilter<'_>,
        offset: usize,
        limit: usize,
    ) -> ActiveLinkPage {
        let keyword = filter.keyword.trim().to_ascii_lowercase();
        let registry = lock(&self.registry);
        let Some(entries) = registry.owners.get(owner) else {
            return ActiveLinkPage {
                items: Vec::new(),
                total: 0,
            };
        };
        let mut selected = Vec::with_capacity(limit.min(entries.len()));
        let mut total = 0;
        for entry in entries
            .values()
            .rev()
            .filter(|entry| entry.matches(&filter, &keyword))
        {
            if total >= offset && selected.len() < limit {
                selected.push(Arc::clone(entry));
            }
            total += 1;
        }
        drop(registry);
        ActiveLinkPage {
            items: selected.iter().map(|entry| entry.snapshot()).collect(),
            total,
        }
    }

    pub fn get(&self, owner: &str, id: Uuid) -> Option<ActiveLinkSnapshot> {
        let entry = lock(&self.registry).owned(owner, id).cloned()?;
        Some(entry.snapshot())
    }

    /// 同一记录上的断开和改速按提交顺序生效
    pub fn set_bandwidth(
        &self,
        owner: &str,
        id: Uuid,
        limits: DeviceBandwidthLimits,
    ) -> ActiveLinkUpdate {
        let registry = lock(&self.registry);
        let Some(entry) = registry.owned(owner, id) else {
            return ActiveLinkUpdate::Missing;
        };
        if *entry.close.borrow() {
            return ActiveLinkUpdate::Closing;
        }
        if !entry.metadata.can_limit {
            return ActiveLinkUpdate::Unsupported;
        }
        entry.bandwidth.replace(limits);
        entry.bandwidth_change.send_if_modified(|current| {
            if *current == limits {
                return false;
            }
            *current = limits;
            true
        });
        ActiveLinkUpdate::Updated(entry.snapshot())
    }

    /// 只对所选的活动连接发送停止信号，重复提交可安全重试
    pub fn disconnect(&self, owner: &str, id: Uuid) -> bool {
        let registry = lock(&self.registry);
        let Some(entry) = registry.owned(owner, id) else {
            return false;
        };
        entry.close.send_if_modified(|closing| {
            let changed = !*closing;
            *closing = true;
            changed
        });
        true
    }
}

impl ActiveLink {
    /// 写入经数据面确认的 Endpoint 路径。
    ///
    /// 入口登记时不能猜测直连或中继。只有 Endpoint 控制面完成路径协商后，
    /// 才允许调用方写入该字段，因此旧链路保持为空是安全的默认值。
    pub fn set_endpoint_route(&self, mode: EndpointRouteMode) -> bool {
        // 只有已由服务端授权并登记了 Endpoint 入口的链路才能写入路径。
        // 服务器入口链路的 endpoint_id 为空，拒绝任何外部声明，避免把
        // 普通中继伪装成客户端直连 Endpoint。
        if self
            .entry
            .metadata
            .endpoint_id
            .as_deref()
            .is_none_or(str::is_empty)
            || self
                .entry
                .metadata
                .endpoint_path
                .as_deref()
                .is_none_or(str::is_empty)
        {
            return false;
        }
        // 连接已进入关闭流程时禁止追加路径事件，避免历史日志在关闭后被回写。
        if *self.entry.close.borrow() {
            return false;
        }
        let mut route = self
            .entry
            .route_mode
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match *route {
            Some(current) => current == mode,
            None => {
                *route = Some(mode);
                drop(route);
                // 路径确认必须进入同一活动记录流，历史日志才能与当前会话一致。
                self.emit(ActivityPhase::RouteSelected, None);
                true
            }
        }
    }

    pub(crate) fn endpoint_route(&self) -> Option<EndpointRouteMode> {
        self.entry
            .route_mode
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .to_owned()
    }
}

pub(super) fn lock(registry: &Mutex<Registry>) -> MutexGuard<'_, Registry> {
    registry.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Registry {
    fn owned(&self, owner: &str, id: Uuid) -> Option<&Arc<Entry>> {
        self.entries
            .get(&id)
            .filter(|entry| entry.metadata.owner == owner)
    }
}

impl Entry {
    fn matches(&self, filter: &ActiveLinkFilter<'_>, keyword: &str) -> bool {
        let metadata = &self.metadata;
        let visible = if metadata.public_route {
            filter.include_public
        } else {
            filter.include_mappings
        };
        visible
            && filter.path.is_none_or(|path| metadata.path == path)
            && filter
                .endpoint_id
                .is_none_or(|endpoint| metadata.endpoint_id.as_deref() == Some(endpoint))
            && filter.route_mode.is_none_or(|mode| {
                self.route_mode
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                    == Some(&mode)
            })
            && filter.client.is_none_or(|client| {
                metadata.provider.as_deref() == Some(client)
                    || metadata.visitor.as_deref() == Some(client)
            })
            && filter
                .provider
                .is_none_or(|provider| metadata.provider.as_deref() == Some(provider))
            && filter
                .visitor
                .is_none_or(|visitor| metadata.visitor.as_deref() == Some(visitor))
            && filter.kind.is_none_or(|kind| metadata.kind == kind)
            && (keyword.is_empty()
                || metadata.path.to_ascii_lowercase().contains(keyword)
                || metadata
                    .peer
                    .is_some_and(|peer| peer.to_string().contains(keyword))
                || metadata
                    .provider
                    .as_ref()
                    .is_some_and(|id| id.contains(keyword))
                || metadata
                    .visitor
                    .as_ref()
                    .is_some_and(|id| id.contains(keyword))
                || self.id.to_string().contains(keyword))
    }

    fn snapshot(&self) -> ActiveLinkSnapshot {
        let metadata = &self.metadata;
        let active_ms = self.active_ms.load(Ordering::Relaxed) as i64;
        ActiveLinkSnapshot {
            id: self.id,
            path: metadata.path.clone(),
            kind: metadata.kind,
            transport: metadata.transport,
            peer: metadata.peer,
            provider: metadata.provider.clone(),
            visitor: metadata.visitor.clone(),
            started_at_ms: self.started_at_ms,
            last_activity_at_ms: self.started_at_ms.saturating_add(active_ms),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            bandwidth: *self.bandwidth_change.borrow(),
            can_limit: metadata.can_limit,
            public_route: metadata.public_route,
            endpoint_id: metadata.endpoint_id.clone(),
            endpoint_path: metadata.endpoint_path.clone(),
            route_mode: self
                .route_mode
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .to_owned(),
            closing: *self.close.borrow(),
        }
    }
}
