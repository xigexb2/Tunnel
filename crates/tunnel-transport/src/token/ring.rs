//! 所有原生入口在升级请求到达时读取同一份口令快照。

use super::TransportToken;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    fs,
    io::AsyncReadExt,
    sync::watch,
    time::{Instant, MissedTickBehavior, interval},
};
use tokio_tungstenite::tungstenite::http::{HeaderMap, header::AUTHORIZATION};
use tunnel_pki as pki;

mod status;
use status::{Counters, ReloadState};
pub use status::{TransportTokenSnapshot, TransportTokenStatus};

const MAX_RING_BYTES: u64 = 1024;
const MAX_OVERLAP_SECONDS: i64 = 3600;
const RELOAD_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct TransportTokenGate {
    inner: Arc<Gate>,
}

struct Gate {
    file: Option<PathBuf>,
    current: watch::Sender<Snapshot>,
    counters: Counters,
}

struct Snapshot {
    credentials: Credentials,
    loaded_at: i64,
    reload_state: ReloadState,
}

struct Credentials {
    revision: u64,
    active: TransportToken,
    previous: Option<Previous>,
}

struct Previous {
    token: TransportToken,
    expires_at: i64,
    deadline: Instant,
    expired: Arc<AtomicBool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RingFile {
    revision: u64,
    active: String,
    previous: Option<PreviousFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviousFile {
    token: String,
    expires_at: i64,
}

impl TransportTokenGate {
    pub fn fixed(token: TransportToken) -> Self {
        Self::new(
            None,
            Credentials {
                revision: 0,
                active: token,
                previous: None,
            },
        )
    }

    pub async fn from_ring(path: PathBuf) -> Result<Self> {
        let bytes = read(&path).await.context("读取初始通信口令环")?;
        let initial = Credentials::parse(&bytes).context("初始通信口令环无效")?;
        let gate = Self::new(Some(path), initial);
        gate.log_revision();
        Ok(gate)
    }

    /// 受数据库代次选择的口令环通过重启生效，禁止文件轮询改写运行代次。
    pub fn from_managed_ring(active_file: &[u8], ring_file: &[u8]) -> Result<Self> {
        ensure!(
            ring_file.len() as u64 <= MAX_RING_BYTES,
            "通信口令环文件太大"
        );
        let active = TransportToken::from_file_bytes(active_file)?;
        let credentials = Credentials::parse(ring_file)?;
        ensure!(
            credentials.active == active,
            "通信口令环与分发文件的生效口令不一致"
        );
        Ok(Self::new(None, credentials))
    }

    fn new(file: Option<PathBuf>, credentials: Credentials) -> Self {
        let (current, _) = watch::channel(Snapshot::loaded(credentials));
        Self {
            inner: Arc::new(Gate {
                file,
                current,
                counters: Counters::default(),
            }),
        }
    }

    /// 管理接口只能读取运行状态与累计计数。
    pub fn status(&self) -> TransportTokenStatus {
        TransportTokenStatus(self.inner.clone())
    }

    /// 已通过设备 key 验证的引导会话使用当前口令建立双向认证连接。
    pub fn active_for_device_key(&self) -> String {
        self.inner
            .current
            .borrow()
            .credentials
            .active
            .encoded()
            .to_owned()
    }

    /// 每条加密连接的升级请求只允许携带一个认证请求头。
    pub fn authorizes(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let (Some(header), None) = (values.next(), values.next()) else {
            self.inner
                .counters
                .other_rejected
                .fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let current = self.inner.current.borrow();
        let active = current.credentials.active.matches_bearer(header);
        let previous = current
            .credentials
            .previous
            .as_ref()
            .filter(|previous| previous.token.matches_bearer(header));
        if active {
            return true;
        }
        let (allowed, counter) = match previous {
            Some(previous) if previous.is_current() => {
                (true, &self.inner.counters.previous_accepted)
            }
            Some(_) => (false, &self.inner.counters.previous_expired_rejected),
            None => (false, &self.inner.counters.other_rejected),
        };
        drop(current);
        counter.fetch_add(1, Ordering::Relaxed);
        allowed
    }

    /// 读到完整、符合规则的新版本后一次性发布给全部入口。
    pub async fn run_reload(&self) {
        let Some(path) = &self.inner.file else {
            return std::future::pending().await;
        };
        let mut ticks = interval(RELOAD_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut observed = None;
        loop {
            ticks.tick().await;
            let bytes = match read(path).await {
                Ok(bytes) => bytes,
                Err(_) => {
                    self.set_reload_state(ReloadState::Unreadable);
                    continue;
                }
            };
            let digest = pki::fingerprint(&bytes);
            if let Some((last, state)) = &observed
                && last == &digest
            {
                self.set_reload_state(*state);
                continue;
            }
            let state = match self.publish(&bytes) {
                Ok(()) => ReloadState::Loaded,
                Err(_) => {
                    tracing::warn!("通信口令环候选未通过校验，保留现行版本");
                    ReloadState::Invalid
                }
            };
            self.set_reload_state(state);
            observed = Some((digest, state));
        }
    }

    fn set_reload_state(&self, state: ReloadState) {
        // 未变化的轮询不获取写锁。重载任务是快照的唯一写入方。
        let changed = self.inner.current.borrow().reload_state != state;
        if !changed {
            return;
        }
        self.inner
            .current
            .send_modify(|current| current.reload_state = state);
        if state == ReloadState::Unreadable {
            tracing::warn!("通信口令环暂不可读，保留现行版本");
        }
    }

    fn publish(&self, bytes: &[u8]) -> Result<()> {
        let mut next = Credentials::parse(bytes)?;
        {
            let snapshot = self.inner.current.borrow();
            let current = &snapshot.credentials;
            if next.revision == current.revision && current.same_keys(&next) {
                return Ok(());
            }
            ensure!(next.revision > current.revision, "通信口令环版本号必须递增");
            current.verify_successor(&mut next)?;
        }
        self.inner.current.send_replace(Snapshot::loaded(next));
        self.log_revision();
        Ok(())
    }

    fn log_revision(&self) {
        let snapshot = self.inner.current.borrow();
        let current = &snapshot.credentials;
        let previous_expires_at = current.previous.as_ref().map(|value| value.expires_at);
        tracing::info!(
            revision = current.revision,
            ?previous_expires_at,
            "通信口令环已生效"
        );
    }
}

impl Snapshot {
    fn loaded(credentials: Credentials) -> Self {
        Self {
            credentials,
            loaded_at: pki::now(),
            reload_state: ReloadState::Loaded,
        }
    }
}

impl Credentials {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let raw: RingFile =
            serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("通信口令环 JSON 无效"))?;
        ensure!(raw.revision > 0, "通信口令环版本号必须大于零");
        let active =
            TransportToken::from_encoded(raw.active.as_bytes()).context("生效口令格式无效")?;
        let previous = raw
            .previous
            .map(|raw| Previous::parse(raw, &active))
            .transpose()?;
        Ok(Self {
            revision: raw.revision,
            active,
            previous,
        })
    }

    fn same_keys(&self, candidate: &Self) -> bool {
        self.active == candidate.active
            && match (&self.previous, &candidate.previous) {
                (None, None) => true,
                (Some(current), Some(next)) => current.same_key(next),
                _ => false,
            }
    }

    fn verify_successor(&self, next: &mut Self) -> Result<()> {
        if self.active == next.active {
            if let Some(previous) = next.previous.as_mut() {
                let current = self
                    .previous
                    .as_ref()
                    .context("已撤下的旧口令不能重新添加")?;
                ensure!(
                    current.same_key(previous),
                    "生效口令未变时不能更改旧口令及其截止时间"
                );
                // 读取同一旧口令时保留本进程第一次计入的单调截止时间。
                previous.deadline = current.deadline;
                previous.expired = current.expired.clone();
            }
        } else {
            ensure!(
                self.previous
                    .as_ref()
                    .is_none_or(|previous| previous.token != next.active),
                "旧口令不能重新设为生效口令"
            );
            if let Some(previous) = &next.previous {
                ensure!(
                    previous.token == self.active,
                    "旧口令须与切换前的生效口令一致"
                );
            }
        }
        Ok(())
    }
}

impl Previous {
    fn parse(raw: PreviousFile, active: &TransportToken) -> Result<Self> {
        let token = TransportToken::from_encoded(raw.token.as_bytes()).context("旧口令格式无效")?;
        ensure!(token != *active, "生效口令与旧口令必须不同");
        let seconds = raw.expires_at.saturating_sub(pki::now());
        ensure!(
            raw.expires_at > 0 && seconds <= MAX_OVERLAP_SECONDS,
            "旧口令截止时间应为 Unix 秒，且距离当前时间不超过一小时"
        );
        Ok(Self {
            token,
            expires_at: raw.expires_at,
            deadline: Instant::now() + Duration::from_secs(seconds.max(0) as u64),
            expired: Arc::new(AtomicBool::new(seconds <= 0)),
        })
    }

    fn same_key(&self, other: &Self) -> bool {
        self.expires_at == other.expires_at && self.token == other.token
    }

    fn is_current(&self) -> bool {
        if pki::now() >= self.expires_at || Instant::now() >= self.deadline {
            // 首次观察到过期后保持撤旧，即使系统时间随后回拨。
            self.expired.store(true, Ordering::Relaxed);
            return false;
        }
        !self.expired.load(Ordering::Relaxed)
    }
}

async fn read(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        fs::metadata(path).await?.is_file(),
        "通信口令环路径必须为普通文件"
    );
    let file = fs::File::open(path).await.context("打开通信口令环")?;
    let metadata = file.metadata().await?;
    ensure!(metadata.is_file(), "通信口令环路径必须为普通文件");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "通信口令环文件不能允许组或其他账号访问"
        );
    }
    let mut bytes = Vec::with_capacity(metadata.len().min(MAX_RING_BYTES) as usize);
    file.take(MAX_RING_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .context("读取通信口令环")?;
    ensure!(bytes.len() as u64 <= MAX_RING_BYTES, "通信口令环文件太大");
    Ok(bytes)
}
