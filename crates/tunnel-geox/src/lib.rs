//! GeoX 数据目录、更新调度和运行时匹配接口。

mod dat;
mod data;
mod persistence;
mod selector;
mod settings;

pub use data::GeoSnapshot;
pub use selector::GeoSelector;
pub use settings::{MIN_INTERVAL_MINUTES, Settings, Urls};

use anyhow::{Context, Result, ensure};
use data::Data;
use serde::Serialize;
use std::{
    future::Future,
    net::IpAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Mutex, Notify},
};

pub type ValidateDownload = fn(&[u8]) -> Result<()>;

pub trait Fetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        proxy_id: Option<&'a str>,
        maximum_bytes: usize,
        validate: ValidateDownload,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;
}

static ACTIVE: RwLock<Weak<Inner>> = RwLock::new(Weak::new());

#[derive(Clone)]
pub struct GeoX(Arc<Inner>);

struct Inner {
    dir: PathBuf,
    change: Mutex<()>,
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

#[derive(Clone, Default, Serialize)]
pub struct Status {
    pub updating: bool,
    pub last_success_at: Option<u64>,
    pub last_attempt_at: Option<u64>,
    pub error: Option<&'static str>,
    pub ready: bool,
}

#[derive(Serialize)]
pub struct View {
    pub settings: Settings,
    pub defaults: Settings,
    pub status: Status,
}

impl GeoX {
    pub async fn open(data: &Path) -> Result<Self> {
        let dir = data.join("geox");
        let path = dir.clone();
        let (settings, data, last_success_at) =
            tokio::task::spawn_blocking(move || persistence::open(&path)).await??;
        let status = Status {
            last_success_at,
            ready: data.is_some(),
            ..Status::default()
        };
        let inner = Arc::new(Inner {
            dir,
            change: Mutex::new(()),
            ready: Notify::new(),
            state: RwLock::new(Runtime {
                settings,
                settings_revision: 0,
                data: data.map(Arc::new),
                queued: false,
                status,
            }),
        });
        *ACTIVE.write().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(&inner);
        Ok(Self(inner))
    }

    pub fn snapshot(&self) -> GeoSnapshot {
        let state = self.read();
        GeoSnapshot::new(state.settings.enabled, state.data.clone())
    }

    pub fn matches(&self, selector: &GeoSelector, ip: IpAddr) -> Option<bool> {
        self.snapshot().matches(selector, ip)
    }

    pub fn view(&self) -> View {
        let state = self.read();
        View {
            settings: state.settings.clone(),
            defaults: Settings::default(),
            status: state.status.clone(),
        }
    }

    pub async fn save(&self, settings: Settings) -> Result<()> {
        settings.validate()?;
        let inner = Arc::clone(&self.0);
        tokio::spawn(async move {
            let _commit = inner.change.lock().await;
            let path = inner.dir.clone();
            let saved = settings.clone();
            tokio::task::spawn_blocking(move || persistence::save_settings(&path, &saved))
                .await??;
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
                    state.status.updating |= state.queued;
                }
                state.settings = settings;
            }
            inner.ready.notify_one();
            Ok(())
        })
        .await?
    }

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

    pub async fn run(&self, fetcher: Arc<dyn Fetcher>) {
        loop {
            if let Some((settings, revision)) = self.next_update() {
                let result = self.update(&settings, revision, fetcher.as_ref()).await;
                let mut state = self.write();
                if let Err(error) = result
                    && state.settings_revision == revision
                {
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
        let stage = persistence::Stage::new(&self.0.dir)?;
        for ((name, url, limit), validate) in settings.urls.files().zip(data::VALIDATORS) {
            let mut download = fetcher.fetch(url, settings.proxy_id.as_deref(), limit, validate);
            // 配置切换时停止等待旧数据源，文件写入和数据发布仍保持顺序。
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
            let mut file = tokio::fs::File::create(stage.path().join(name)).await?;
            file.write_all(&bytes).await?;
            file.sync_all().await?;
        }
        let (stage, data) = tokio::task::spawn_blocking(move || {
            let data = Data::load(stage.path())?;
            Ok::<_, anyhow::Error>((stage, data))
        })
        .await??;
        let _commit = self.0.change.lock().await;
        if self.read().settings_revision != revision {
            return Ok(());
        }
        let dir = self.0.dir.clone();
        let updated = unix_seconds();
        tokio::task::spawn_blocking(move || stage.install(&dir, updated)).await??;
        let mut state = self.write();
        state.data = Some(Arc::new(data));
        state.status.last_success_at = Some(updated);
        state.status.error = None;
        state.status.ready = true;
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

pub fn active_snapshot() -> GeoSnapshot {
    ACTIVE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .upgrade()
        .map_or_else(GeoSnapshot::default, |inner| GeoX(inner).snapshot())
}
