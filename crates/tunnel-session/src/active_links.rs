//! 管理单条业务连接的可观测状态、停止信号和动态限速

use std::{
    collections::{BTreeMap, HashMap},
    future::pending,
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

mod model;
pub use model::{
    ActiveLinkFilter, ActiveLinkKind, ActiveLinkMetadata, ActiveLinkPage, ActiveLinkSnapshot,
    ActiveLinkUpdate,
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
struct Registry {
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
    active_ms: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    datagrams_up: AtomicU64,
    datagrams_down: AtomicU64,
    bandwidth: ProviderBandwidth,
    bandwidth_change: watch::Sender<DeviceBandwidthLimits>,
    close: watch::Sender<bool>,
    recorder: Arc<dyn ActivityRecorder>,
}

/// 由业务转发任务持有至其结束，正常关闭、异常和取消均移除对应记录
pub struct ActiveLink {
    registry: Weak<Mutex<Registry>>,
    entry: Arc<Entry>,
}

impl ActiveLinks {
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
            active_ms: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            datagrams_up: AtomicU64::new(0),
            datagrams_down: AtomicU64::new(0),
            bandwidth: ProviderBandwidth::default(),
            bandwidth_change: watch::Sender::new(DeviceBandwidthLimits::default()),
            close: watch::Sender::new(false),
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
        link.emit(ActivityPhase::Opened, None);
        link.emit(ActivityPhase::Established, None);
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
            closing: *self.close.borrow(),
        }
    }
}

impl ActiveLink {
    pub fn bandwidth(&self) -> &ProviderBandwidth {
        &self.entry.bandwidth
    }

    pub fn subscribe_bandwidth(&self) -> watch::Receiver<DeviceBandwidthLimits> {
        self.entry.bandwidth_change.subscribe()
    }

    /// 转发两端可各自等待同一次关闭操作。
    pub fn subscribe_close(&self) -> watch::Receiver<bool> {
        self.entry.close.subscribe()
    }

    pub async fn closed(&self) {
        let _ = self.subscribe_close().wait_for(|closing| *closing).await;
    }

    pub async fn wait_closed(link: Option<&Self>) {
        match link {
            Some(link) => link.closed().await,
            None => pending().await,
        }
    }

    /// 入向记录访问端到目标的数据量，出向记录目标返回的数据量
    pub fn record(&self, bytes: usize, upload: bool) {
        self.record_with_kind(bytes, upload, false);
    }

    /// 记录字节与可选的数据报数量。
    pub fn record_with_kind(&self, bytes: usize, upload: bool, datagram: bool) {
        if bytes == 0 {
            return;
        }
        let entry = &self.entry;
        let counter = if upload {
            &entry.bytes_up
        } else {
            &entry.bytes_down
        };
        counter.fetch_add(bytes as u64, Ordering::Relaxed);
        if datagram {
            let counter = if upload {
                &entry.datagrams_up
            } else {
                &entry.datagrams_down
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
        self.mark_activity();
    }

    /// 汇总端侧累计值，延迟或重复的观测保持计数单调。
    pub fn record_totals(&self, up: u64, down: u64) {
        let entry = &self.entry;
        let old_up = entry.bytes_up.fetch_max(up, Ordering::Relaxed);
        let old_down = entry.bytes_down.fetch_max(down, Ordering::Relaxed);
        if up > old_up || down > old_down {
            self.mark_activity();
        }
    }

    fn mark_activity(&self) {
        let entry = &self.entry;
        entry.active_ms.fetch_max(
            entry.started.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );
    }

    fn emit(&self, phase: ActivityPhase, close_reason: Option<String>) {
        let entry = &self.entry;
        let now = now_ms();
        let duration_ms = entry.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let disconnected = matches!(phase, ActivityPhase::Closed | ActivityPhase::Blocked);
        entry.recorder.record(ActivityEvent {
            id: entry.id,
            phase,
            owner: entry.metadata.owner.clone(),
            path: entry.metadata.path.clone(),
            kind: entry.metadata.kind,
            transport: entry.metadata.transport,
            peer: entry.metadata.peer,
            provider: entry.metadata.provider.clone(),
            visitor: entry.metadata.visitor.clone(),
            target: entry.metadata.target.clone(),
            public_route: entry.metadata.public_route,
            happened_at_ms: now,
            started_at_ms: entry.started_at_ms,
            established_at_ms: matches!(phase, ActivityPhase::Established | ActivityPhase::Closed)
                .then_some(entry.started_at_ms),
            disconnected_at_ms: disconnected.then_some(now),
            duration_ms: disconnected.then_some(duration_ms),
            bytes_up: entry.bytes_up.load(Ordering::Relaxed),
            bytes_down: entry.bytes_down.load(Ordering::Relaxed),
            datagrams_up: entry.datagrams_up.load(Ordering::Relaxed),
            datagrams_down: entry.datagrams_down.load(Ordering::Relaxed),
            security_action: Some("allow".to_owned()),
            security_rule: None,
            close_reason,
        });
    }
}

impl Drop for ActiveLink {
    fn drop(&mut self) {
        self.emit(ActivityPhase::Closed, Some("connection_closed".to_owned()));
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        let mut registry = lock(&registry);
        registry.entries.remove(&self.entry.id);
        let owner = &self.entry.metadata.owner;
        if let Some(entries) = registry.owners.get_mut(owner) {
            entries.remove(&self.entry.order);
            if entries.is_empty() {
                registry.owners.remove(owner);
            }
        }
    }
}

fn lock(registry: &Mutex<Registry>) -> MutexGuard<'_, Registry> {
    registry.lock().unwrap_or_else(PoisonError::into_inner)
}
