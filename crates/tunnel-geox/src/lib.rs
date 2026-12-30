//! GeoX 数据库持久化、更新调度和运行时匹配接口。

mod dat;
mod data;
mod persistence;
mod selector;
mod settings;

pub use data::GeoSnapshot;
pub use persistence::{Store, StoreChanges, StoreFuture};
pub use selector::GeoSelector;
pub use settings::{MIN_INTERVAL_MINUTES, Settings, Urls};

use anyhow::{Context, Result, ensure};
use data::{Data, GenerationData};
use persistence::{Generation, Inventory};
use serde::Serialize;
use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, Notify};

/// 验证完整下载内容的回调。成功时调用端才会进入写入阶段
pub type ValidateDownload = fn(&[u8]) -> Result<()>;

/// 通过指定下载配置取得数据，文件传输时遵守调用端的大小限制
pub trait Fetcher: Send + Sync {
    /// 下载指定地址的数据，按字节限制接收内容并应用格式校验
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        proxy_id: Option<&'a str>,
        maximum_bytes: usize,
        validate: ValidateDownload,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;
}

static ACTIVE: RwLock<Weak<Inner>> = RwLock::new(Weak::new());

/// 持有 GeoX 的持久设置、更新调度与不可变运行快照
#[derive(Clone)]
pub struct GeoX(Arc<Inner>);

struct Inner {
    store: Box<dyn Store>,
    change: Mutex<Inventory>,
    ready: Notify,
    state: RwLock<Runtime>,
}

struct Runtime {
    settings: Settings,
    settings_revision: u64,
    data: Option<Arc<Data>>,
    queued: bool,
    status: Status,
}

/// 管理端可展示的数据加载与更新状态
#[derive(Clone, Default, Serialize)]
pub struct Status {
    /// 已登记或正在执行一次更新
    pub updating: bool,
    /// 最近一次成功安装的 Unix 时间戳，单位为秒
    pub last_success_at: Option<u64>,
    /// 最近一次尝试更新的 Unix 时间戳，单位为秒
    pub last_attempt_at: Option<u64>,
    /// 可直接展示的最后一次更新错误
    pub error: Option<&'static str>,
    /// 当前已加载可查询的数据批次
    pub ready: bool,
}

/// 来源地址的 GeoX 归属信息。数据库缺少对应记录时字段保持为空。
#[derive(Clone, Debug, Default, Serialize)]
pub struct IpInformation {
    /// ISO 3166-1 alpha-2 国家代码。
    pub country_code: Option<String>,
    /// 优先使用简体中文国家名称，其次使用英文名称。
    pub country_name: Option<String>,
    /// 自治系统编号。
    pub asn: Option<u32>,
    /// ASN 注册组织，可作为运营商或网络组织名称展示。
    pub organization: Option<String>,
}

/// 供管理端一次读取的 GeoX 策略与状态
#[derive(Serialize)]
pub struct View {
    pub settings: Settings,
    pub defaults: Settings,
    pub status: Status,
}

impl GeoX {
    /// 从数据库加载已发布的数据与设置，随后发布运行快照。
    pub async fn open(store: impl Store + 'static) -> Result<Self> {
        let (settings, inventory, active) = persistence::open(&store).await?;
        let (data, last_success_at) = active.map_or((None, None), |(data, updated)| {
            (Some(Arc::new(data)), Some(updated))
        });
        let status = Status {
            last_success_at,
            ready: data.is_some(),
            error: inventory
                .using_previous
                .then_some("当前 GeoX 数据批次不可用，正在使用上一份有效数据"),
            ..Status::default()
        };
        let inner = Arc::new(Inner {
            store: Box::new(store),
            change: Mutex::new(inventory),
            ready: Notify::new(),
            state: RwLock::new(Runtime {
                settings,
                settings_revision: 0,
                data,
                queued: false,
                status,
            }),
        });
        *ACTIVE.write().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(&inner);
        Ok(Self(inner))
    }

    /// 捕获当前不可变查询视图，调用端可在后续更新期间继续使用
    pub fn snapshot(&self) -> GeoSnapshot {
        let state = self.read();
        GeoSnapshot::new(state.settings.enabled, state.data.clone())
    }

    /// 按当前快照匹配规则，数据无法支持判断时返回空值
    pub fn matches(&self, selector: &GeoSelector, ip: IpAddr) -> Option<bool> {
        self.snapshot().matches(selector, ip)
    }

    /// 读取管理界面需要的当前配置和状态
    pub fn view(&self) -> View {
        let state = self.read();
        View {
            settings: state.settings.clone(),
            defaults: Settings::default(),
            status: state.status.clone(),
        }
    }

    /// 在独立任务中串行提交配置，发布状态前先持久化。调用方取消等待时，已启动的提交可以继续
    pub async fn save(&self, settings: Settings) -> Result<()> {
        settings.validate()?;
        let inner = Arc::clone(&self.0);
        tokio::spawn(async move {
            let _commit = inner.change.lock().await;
            persistence::save_settings(inner.store.as_ref(), &settings).await?;
            {
                let mut state = inner.state.write().unwrap_or_else(PoisonError::into_inner);
                let source_changed = state.settings.urls != settings.urls
                    || state.settings.proxy_id != settings.proxy_id;
                if source_changed || state.settings.enabled != settings.enabled {
                    state.settings_revision += 1;
                    state.status.last_attempt_at = None;
                    state.status.error = None;
                    if !settings.enabled {
                        state.queued = false;
                    } else if source_changed && settings.auto_update {
                        state.queued = true;
                    }
                    // 旧修订的任务已失效，界面和手动更新入口只跟踪新修订的队列。
                    state.status.updating = state.queued;
                }
                state.settings = settings;
            }
            inner.ready.notify_one();
            Ok(())
        })
        .await?
    }

    /// 满足当前启用条件时登记一次手动更新，已在更新时返回否定结果
    pub fn request_update(&self) -> bool {
        let mut state = self.write();
        if !state.settings.enabled || state.status.updating {
            return false;
        }
        state.queued = true;
        state.status.updating = true;
        state.status.error = None;
        self.0.ready.notify_one();
        true
    }

    /// 监听手动更新和自动调度信号，通过提供的下载器更新整批数据
    pub async fn run(&self, fetcher: Arc<dyn Fetcher>) {
        loop {
            if let Some((settings, revision)) = self.next_update() {
                tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", revision, "开始更新 GeoX 数据");
                let result = self.update(&settings, revision, fetcher.as_ref()).await;
                let mut state = self.write();
                if state.settings_revision != revision {
                    tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", revision, "GeoX 配置已更改，旧任务结束");
                } else if let Err(error) = result {
                    tracing::warn!(target: "tunnel_console::server", runtime_event = "console.step", revision, "GeoX 数据更新失败，请检查下载源和代理");
                    tracing::warn!(%error, "GeoX 更新未完成");
                    state.status.error = Some("更新失败，请检查下载地址和代理配置后重试");
                }
                state.status.updating = state.queued;
                continue;
            }
            tokio::select! {
                _ = self.0.ready.notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(15)) => {},
            }
        }
    }

    fn next_update(&self) -> Option<(Settings, u64)> {
        let mut state = self.write();
        if !state.settings.enabled {
            state.queued = false;
            state.status.updating = false;
            return None;
        }
        let now = unix_seconds();
        let interval = u64::from(state.settings.update_interval_minutes) * 60;
        let reference = state
            .status
            .last_attempt_at
            .or(state.status.last_success_at);
        if !state.queued
            && (!state.settings.auto_update
                || reference.is_some_and(|value| now.saturating_sub(value) < interval))
        {
            return None;
        }
        state.queued = false;
        state.status.updating = true;
        state.status.last_attempt_at = Some(now);
        Some((state.settings.clone(), state.settings_revision))
    }

    async fn update(
        &self,
        settings: &Settings,
        revision: u64,
        fetcher: &dyn Fetcher,
    ) -> Result<()> {
        let mut files = std::array::from_fn(|_| Vec::new());
        for ((slot, (name, url, limit)), validate) in files
            .iter_mut()
            .zip(settings.urls.files())
            .zip(data::VALIDATORS)
        {
            let mut download = fetcher.fetch(url, settings.proxy_id.as_deref(), limit, validate);
            // 配置切换后放弃旧来源，已生效的运行快照继续提供查询。
            let bytes = loop {
                if self.read().settings_revision != revision {
                    return Ok(());
                }
                tokio::select! {
                    result = &mut download => break result.with_context(|| format!("下载 {name}"))?,
                    _ = self.0.ready.notified() => {},
                }
            };
            ensure!(
                !bytes.is_empty() && bytes.len() <= limit,
                "GeoX 文件大小无效"
            );
            *slot = bytes;
        }
        let updated = unix_seconds();
        let (generation, data) = tokio::task::spawn_blocking(move || {
            let data = GenerationData::decode(files)?;
            let generation = Generation::new(&data, updated);
            Ok::<_, anyhow::Error>((generation, data))
        })
        .await??;
        let mut inventory = self.0.change.lock().await;
        if self.read().settings_revision != revision {
            return Ok(());
        }
        let ready = self.read().data.is_some();
        inventory
            .install(self.0.store.as_ref(), generation, &data, ready)
            .await?;
        let mut state = self.write();
        state.data = Some(Arc::new(data.data));
        state.status.last_success_at = Some(updated);
        state.status.error = None;
        state.status.ready = true;
        drop(state);
        tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", revision, "GeoX 新数据已加载");
        Ok(())
    }

    fn read(&self) -> RwLockReadGuard<'_, Runtime> {
        self.0.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Runtime> {
        self.0.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 取得已发布的进程级查询视图，初始化前返回空快照
pub fn active_snapshot() -> GeoSnapshot {
    ACTIVE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .upgrade()
        .map_or_else(GeoSnapshot::default, |inner| GeoX(inner).snapshot())
}
