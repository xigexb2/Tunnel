//! 在设备身份目录持久化待网关确认的直连样本。

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{CONTROL, Request, Response};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

const CAPACITY: usize = 256;
const RECORD_BYTES: u64 = 2_048;
const IO_BUDGET: Duration = Duration::from_secs(4);
const REPLAY_PAGE: usize = 8;

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    access_id: Uuid,
    expires_at: i64,
    sampled_at_ms: i64,
    bytes_up: u64,
    bytes_down: u64,
    endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_sample: Option<bool>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    visitor_checkpoint: bool,
}

impl Report {
    fn request(&self) -> Request {
        if let Some(final_sample) = self.provider_sample {
            Request::P2pProviderReplay {
                access_id: self.access_id,
                sampled_at_ms: self.sampled_at_ms,
                bytes_up: self.bytes_up,
                bytes_down: self.bytes_down,
                final_sample,
            }
        } else {
            Request::P2pTrafficReplay {
                access_id: self.access_id,
                sampled_at_ms: self.sampled_at_ms,
                bytes_up: self.bytes_up,
                bytes_down: self.bytes_down,
                checkpoint: self.visitor_checkpoint,
            }
        }
    }

    fn is_checkpoint(&self) -> bool {
        self.visitor_checkpoint || self.provider_sample == Some(false)
    }
}

pub(super) enum Sample {
    Visitor { final_sample: bool },
    Provider { final_sample: bool },
}

pub(super) async fn grant(control: &mut Socket) -> Result<Option<i64>> {
    match timeout(IO_BUDGET, wire::receive(control)).await?? {
        Response::P2pReportGrant { replay_until } => Ok(replay_until),
        _ => bail!("网关未确认直连报告补报状态"),
    }
}

pub(super) async fn persist_sample(
    config: &Config,
    access_id: Uuid,
    expires_at: i64,
    (bytes_up, bytes_down): (u64, u64),
    sample: Sample,
) -> Option<PathBuf> {
    let sampled_at_ms = now_ms()?;
    let report = Report {
        access_id,
        expires_at,
        sampled_at_ms,
        bytes_up,
        bytes_down,
        endpoint: config.endpoint.clone(),
        provider_sample: match sample {
            Sample::Provider { final_sample } => Some(final_sample),
            Sample::Visitor { .. } => None,
        },
        visitor_checkpoint: matches!(
            sample,
            Sample::Visitor {
                final_sample: false
            }
        ),
    };
    let dir = queue_path(config);
    match tokio::task::spawn_blocking(move || store(&dir, report)).await {
        Ok(Ok(path)) => Some(path),
        failure => {
            tracing::warn!(?failure, %access_id, "直连样本未保存到本机补报队列");
            None
        }
    }
}

fn now_ms() -> Option<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
    .ok()
}

pub(super) async fn acknowledge(path: Option<PathBuf>) {
    let Some(path) = path else {
        return;
    };
    if let Err(error) = tokio::fs::remove_file(path).await
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(%error, "未能删除已确认的直连样本，后续会幂等重试");
    }
}

pub(crate) fn start(config: Config, identity: watch::Receiver<Arc<ActiveIdentity>>) -> JoinSet<()> {
    let mut jobs = JoinSet::new();
    jobs.spawn(async move {
        let mut clock = tokio::time::interval(Duration::from_secs(10));
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            clock.tick().await;
            let active = identity.borrow().clone();
            if let Err(error) = replay_page(&config, &active).await {
                tracing::debug!(%error, "直连末次样本暂不能补报");
            }
        }
    });
    jobs
}

fn queue_path(config: &Config) -> PathBuf {
    config.directory.join("direct-traffic-pending")
}

async fn replay_page(config: &Config, active: &ActiveIdentity) -> Result<()> {
    let dir = queue_path(config);
    let endpoint = config.endpoint.clone();
    let entries = tokio::task::spawn_blocking(move || ready(&dir, &endpoint)).await??;
    for (path, report) in entries {
        let confirmed = timeout(IO_BUDGET, async {
            let mut socket = wire::connect(&config.endpoint, CONTROL, &active.tls).await?;
            wire::send(&mut socket, &report.request()).await?;
            wire::receive(&mut socket).await
        })
        .await?;
        match confirmed? {
            Response::P2pTrafficRecorded => acknowledge_replayed(path, report).await?,
            Response::P2pTrafficReplayExpired => {
                tracing::warn!(access_id = %report.access_id, "直连末次样本的补报授权已失效");
                acknowledge_replayed(path, report).await?;
            }
            _ => bail!("网关未确认直连流量补报"),
        }
    }
    Ok(())
}

async fn acknowledge_replayed(path: PathBuf, report: Report) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let _lock = lock_queue(path.parent().context("直连队列缺少父目录")?)?;
        if read_report(&path).is_ok_and(|current| current == report) {
            remove_entry(&path)?;
        }
        Ok(())
    })
    .await?
}

fn store(dir: &Path, report: Report) -> Result<PathBuf> {
    match create_directory(dir) {
        Ok(()) => sync_directory(dir.parent().context("直连队列缺少父目录")?)?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let _lock = lock_queue(dir)?;
    let files = live_entries(dir)?;
    if let Some((path, previous)) = files
        .iter()
        .find(|(_, entry)| entry.access_id == report.access_id)
    {
        // 周期落盘任务晚于末次样本完成时，只保留末次报告与单调水位。
        if !previous.is_checkpoint()
            || report.bytes_up < previous.bytes_up
            || report.bytes_down < previous.bytes_down
        {
            return Ok(path.clone());
        }
    } else {
        ensure!(files.len() < CAPACITY, "直连末次样本队列已满");
    }
    let encoded = serde_json::to_vec(&report)?;
    ensure!(
        encoded.len() as u64 <= RECORD_BYTES,
        "直连末次样本超出存储限制"
    );
    let path = dir.join(format!("{}.json", report.access_id));
    let staging = dir.join("staging");
    // 同目录原子发布，只在完整文件落盘后允许网络发送。
    match fs::remove_file(&staging) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let result = (|| {
        let mut file = file_options().create_new(true).write(true).open(&staging)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&staging, &path)?;
        sync_directory(dir)?;
        Ok(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(staging);
    }
    result
}

fn ready(dir: &Path, endpoint: &str) -> Result<Vec<(PathBuf, Report)>> {
    match fs::symlink_metadata(dir) {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    }
    let _lock = lock_queue(dir)?;
    let mut entries = live_entries(dir)?;
    let cutoff = now_ms().unwrap_or(0).saturating_sub(30_000);
    // 先提交末次样本，旧网关暂时无法确认部分样本时仍可处理末次报告。
    entries.sort_unstable_by_key(|(_, report)| (report.is_checkpoint(), report.sampled_at_ms));
    Ok(entries
        .into_iter()
        .filter(|(_, report)| {
            report.endpoint == endpoint
                && (!report.is_checkpoint() || report.sampled_at_ms <= cutoff)
        })
        .take(REPLAY_PAGE)
        .collect())
}

fn live_entries(dir: &Path) -> Result<Vec<(PathBuf, Report)>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)?.take(CAPACITY + 3) {
        let entry = entry?;
        let path = entry.path();
        let Some(id) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|id| id.parse::<Uuid>().ok())
        else {
            continue;
        };
        if path.extension().and_then(|suffix| suffix.to_str()) != Some("json")
            || !entry.file_type()?.is_file()
        {
            continue;
        }
        let parsed = read_report(&path).and_then(|report| {
            ensure!(report.access_id == id, "直连末次样本文件名与标识不符");
            Ok(report)
        });
        match parsed {
            Ok(report) if report.expires_at > tunnel_pki::now() => entries.push((path, report)),
            Ok(_) => {
                tracing::warn!(%id, "本机队列中的直连末次样本已到期");
                remove_entry(&path)?;
            }
            Err(error) => {
                tracing::warn!(%error, %id, "本机队列中的直连末次样本无法读取");
                remove_entry(&path)?;
            }
        }
    }
    Ok(entries)
}

fn read_report(path: &Path) -> Result<Report> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "直连样本必须是普通文件"
    );
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.len() <= RECORD_BYTES,
        "直连样本超出存储限制"
    );
    Ok(serde_json::from_reader(file.take(RECORD_BYTES))?)
}

fn remove_entry(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn lock_queue(dir: &Path) -> Result<File> {
    ensure!(
        fs::symlink_metadata(dir)?.file_type().is_dir(),
        "直连样本队列必须是实际目录"
    );
    let lock_file = dir.join("lock");
    let file = file_options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_file)?;
    file.lock()?;
    Ok(file)
}

fn file_options() -> OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.mode(0o600);
        options
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
    }
}

fn create_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}
