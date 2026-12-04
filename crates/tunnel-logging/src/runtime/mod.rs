//! 保存管理台可查询的进程日志，条数和每条记录的内容均有固定上限。

mod subscriber;

pub(crate) use subscriber::{RuntimeLayer, enabled};

use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use time::OffsetDateTime;

const CAPACITY: usize = 5_000;

static LOGS: OnceLock<RuntimeLogs> = OnceLock::new();

pub fn global() -> &'static RuntimeLogs {
    LOGS.get_or_init(RuntimeLogs::default)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn keywords(self) -> [&'static str; 2] {
        match self {
            Self::Debug => ["debug", "调试"],
            Self::Info => ["info", "信息"],
            Self::Warn => ["warn", "警告"],
            Self::Error => ["error", "错误"],
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub level: Level,
    pub sample_initial: u32,
    pub sample_every: u32,
    pub retention_hours: u32,
    pub include_api_access: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            level: Level::Info,
            sample_initial: 100,
            sample_every: 1,
            retention_hours: 720,
            include_api_access: false,
        }
    }
}

impl Settings {
    pub fn is_valid(self) -> bool {
        self.validation_error().is_none()
    }

    /// 返回第一个需要用户修正的日志设置。
    pub fn validation_error(self) -> Option<&'static str> {
        if self.sample_initial > 10_000 {
            return Some("采样初始条数须为 0 至 10000 的整数");
        }
        if !(1..=10_000).contains(&self.sample_every) {
            return Some("后续采样间隔须为 1 至 10000 的整数");
        }
        if !(1..=720).contains(&self.retention_hours) {
            return Some("保留时长须为 1 至 720 小时");
        }
        None
    }
}

#[derive(Clone, Default)]
pub struct Filter {
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub level: Option<Level>,
    pub component: Option<String>,
    pub keyword: Option<String>,
}

impl Filter {
    pub fn is_valid(&self) -> bool {
        self.from.is_none_or(|from| from >= 0)
            && self.to.is_none_or(|to| to >= 0)
            && self.from.zip(self.to).is_none_or(|(from, to)| from <= to)
            && self
                .component
                .as_ref()
                .is_none_or(|value| !value.trim().is_empty() && value.len() <= 64)
            && self
                .keyword
                .as_ref()
                .is_none_or(|value| !value.trim().is_empty() && value.len() <= 160)
    }

    pub fn is_filtered(&self) -> bool {
        self.from.is_some()
            || self.to.is_some()
            || self.level.is_some()
            || self.component.is_some()
            || self.keyword.is_some()
    }
}

#[derive(Clone, Serialize)]
struct Entry {
    id: u64,
    occurred_at: i64,
    level: Level,
    component: &'static str,
    message: String,
    #[serde(skip)]
    recorded: Instant,
}

#[derive(Serialize)]
pub struct Page {
    items: Vec<Entry>,
    total: usize,
    page: usize,
    page_size: usize,
    stats: Stats,
    settings: Settings,
}

#[derive(Serialize)]
struct Stats {
    capacity: usize,
    stored: usize,
    written: u64,
    dropped: u64,
}

#[derive(Default)]
pub struct RuntimeLogs {
    state: Mutex<LogBuffer>,
    include_api_access: AtomicBool,
}

#[derive(Default)]
struct LogBuffer {
    items: VecDeque<Entry>,
    settings: Settings,
    sampling_count: u64,
    written: u64,
    dropped: u64,
}

impl RuntimeLogs {
    fn lock(&self) -> MutexGuard<'_, LogBuffer> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn configure(&self, settings: Settings) -> bool {
        if !settings.is_valid() {
            return false;
        }
        let mut buffer = self.lock();
        buffer.settings = settings;
        buffer.sampling_count = 0;
        buffer.prune();
        self.include_api_access
            .store(settings.include_api_access, Ordering::Relaxed);
        true
    }

    pub fn page(&self, filter: &Filter, page: usize, page_size: usize) -> Page {
        let mut buffer = self.lock();
        buffer.prune();
        let offset = page.saturating_sub(1).saturating_mul(page_size);
        let matches = predicate(filter);
        let mut total = 0;
        let mut items = Vec::new();
        for entry in buffer.items.iter().rev().filter(|entry| matches(entry)) {
            if total >= offset && items.len() < page_size {
                items.push(entry.clone());
            }
            total += 1;
        }
        Page {
            items,
            total,
            page,
            page_size,
            settings: buffer.settings,
            stats: Stats {
                capacity: CAPACITY,
                stored: buffer.items.len(),
                written: buffer.written,
                dropped: buffer.dropped,
            },
        }
    }

    pub fn clear(&self, filter: &Filter) -> usize {
        let mut buffer = self.lock();
        buffer.prune();
        let before = buffer.items.len();
        let matches = predicate(filter);
        buffer.items.retain(|entry| !matches(entry));
        before - buffer.items.len()
    }

    /// 访问日志只使用状态码，不收集请求地址、参数、用户或请求内容。
    pub fn record_api(&self, status: u16) {
        if !self.include_api_access.load(Ordering::Relaxed) {
            return;
        }
        let mut buffer = self.lock();
        if !buffer.settings.include_api_access {
            return;
        }
        let level = match status {
            500..=599 => Level::Error,
            400..=499 => Level::Warn,
            _ => Level::Info,
        };
        buffer.record(level, "admin.api", || {
            format!("管理请求完成（HTTP {status}）")
        });
    }
}

impl LogBuffer {
    fn prune(&mut self) {
        let retention = Duration::from_secs(u64::from(self.settings.retention_hours) * 3600);
        while self
            .items
            .front()
            .is_some_and(|entry| entry.recorded.elapsed() >= retention)
        {
            self.items.pop_front();
        }
    }

    fn record(&mut self, level: Level, component: &'static str, message: impl FnOnce() -> String) {
        if level < self.settings.level {
            return;
        }
        // 警告与错误不采样，保留故障诊断信号。
        if level < Level::Warn {
            self.sampling_count = self.sampling_count.saturating_add(1);
            let first = u64::from(self.settings.sample_initial);
            let every = u64::from(self.settings.sample_every);
            if self.sampling_count > first && !(self.sampling_count - first).is_multiple_of(every) {
                return;
            }
        }
        self.prune();
        if self.items.len() == CAPACITY {
            self.items.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.written = self.written.saturating_add(1);
        self.items.push_back(Entry {
            id: self.written,
            occurred_at: OffsetDateTime::now_utc().unix_timestamp(),
            recorded: Instant::now(),
            level,
            component,
            message: message(),
        });
    }
}

fn predicate(filter: &Filter) -> impl Fn(&Entry) -> bool + '_ {
    let keyword = filter
        .keyword
        .as_deref()
        .map(str::trim)
        .filter(|word| !word.is_empty());
    move |entry| {
        filter.from.is_none_or(|from| from <= entry.occurred_at)
            && filter.to.is_none_or(|to| to >= entry.occurred_at)
            && filter.level.is_none_or(|level| level == entry.level)
            && filter
                .component
                .as_deref()
                .is_none_or(|name| name.trim() == entry.component)
            && keyword.is_none_or(|word| {
                let [level, localized_level] = entry.level.keywords();
                [entry.component, level, localized_level, &entry.message]
                    .into_iter()
                    .any(|field| {
                        field
                            .as_bytes()
                            .windows(word.len())
                            .any(|candidate| candidate.eq_ignore_ascii_case(word.as_bytes()))
                    })
            })
    }
}
