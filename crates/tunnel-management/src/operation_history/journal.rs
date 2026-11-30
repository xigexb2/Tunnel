//! 有界单批次日志，采样落盘后才访问数据库。

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tunnel_storage::{
    Database,
    history::{AttributedSample, FlowBatch, TrafficSample, flow_buckets},
};
use uuid::Uuid;

const MAGIC: &[u8; 8] = b"XGFLW001";
const HEADER: usize = MAGIC.len() + 32;
const MAX_BATCH: usize = 32 * 1024 * 1024;
const MAX_IDENTITY: usize = 512;
const IDENTITY: &str = "source";
const PENDING: &str = "pending";

#[derive(Deserialize, Serialize)]
struct Identity {
    database: Uuid,
    source: Uuid,
}

#[derive(Serialize)]
struct BatchRef<'a> {
    id: Uuid,
    at: i64,
    data: &'a [TrafficSample],
    attributed: &'a [AttributedSample],
}

#[derive(Deserialize)]
struct Batch {
    id: Uuid,
    at: i64,
    data: Vec<TrafficSample>,
    #[serde(default)]
    attributed: Vec<AttributedSample>,
}

pub struct Journal {
    dir: PathBuf,
    source: Uuid,
    // 后台磁盘操作可能在异步调用取消后继续，锁覆盖实际文件操作。
    disk: Mutex<()>,
    _lock: File,
}

impl Journal {
    pub(super) async fn open(
        dir: PathBuf,
        db: &Database,
    ) -> Result<(Arc<Self>, Option<Arc<FlowBatch>>)> {
        let database = db.flow_journal_identity().await?;
        let (journal, batch) = tokio::task::spawn_blocking(move || open(dir, database))
            .await?
            .context("打开流量统计日志")?;
        db.register_flow_journal(journal.source).await?;
        Ok((Arc::new(journal), batch.map(Arc::new)))
    }

    pub(super) fn source(&self) -> Uuid {
        self.source
    }

    pub(super) async fn persist(self: &Arc<Self>, batch: Arc<FlowBatch>) -> Result<()> {
        let journal = self.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _guard = journal
                .disk
                .lock()
                .map_err(|_| io::Error::other("流量统计日志锁失效"))?;
            if let Some(existing) = read::<Batch>(&journal.dir.join(PENDING), MAX_BATCH)? {
                ensure!(existing.id == batch.id, "待确认统计批次与当前采样不一致");
                sync_dir(&journal.dir)?;
                return Ok(());
            }
            let data = BatchRef {
                id: batch.id,
                at: batch.at,
                data: &batch.data,
                attributed: &batch.attributed,
            };
            write(&journal.dir, PENDING, &data, MAX_BATCH)
        })
        .await?
        .context("写入流量统计日志")
    }

    pub(super) async fn acknowledge(self: &Arc<Self>, expected: Uuid) -> Result<()> {
        let journal = self.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _guard = journal
                .disk
                .lock()
                .map_err(|_| io::Error::other("流量统计日志锁失效"))?;
            let path = journal.dir.join(PENDING);
            if let Some(batch) = read::<Batch>(&path, MAX_BATCH)? {
                ensure!(batch.id == expected, "待确认的统计批次已变更");
                fs::remove_file(path)?;
            }
            sync_dir(&journal.dir)
        })
        .await?
        .context("清除已提交的流量统计批次")
    }
}

fn open(dir: PathBuf, database: Uuid) -> Result<(Journal, Option<FlowBatch>)> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(&dir) {
        Ok(()) => {
            let parent = dir.parent().filter(|path| !path.as_os_str().is_empty());
            sync_dir(parent.unwrap_or(Path::new(".")))?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    ensure!(
        fs::symlink_metadata(&dir)?.file_type().is_dir(),
        "统计日志路径必须是实际目录"
    );
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("lock"))?;
    lock.try_lock().context("统计日志目录已由服务进程占用")?;
    let pending = read::<Batch>(&dir.join(PENDING), MAX_BATCH)?;
    let identity = match read::<Identity>(&dir.join(IDENTITY), MAX_IDENTITY)? {
        Some(identity) => identity,
        None => {
            ensure!(pending.is_none(), "缺少待恢复批次对应的日志身份");
            let identity = Identity {
                database,
                source: Uuid::new_v4(),
            };
            write(&dir, IDENTITY, &identity, MAX_IDENTITY)?;
            identity
        }
    };
    ensure!(identity.database == database, "统计日志目录属于其他数据库");
    let pending = pending
        .map(|batch| -> Result<_> {
            ensure!(
                !batch.id.is_nil() && !batch.data.is_empty(),
                "统计批次内容无效"
            );
            Ok(FlowBatch {
                id: batch.id,
                at: batch.at,
                buckets: flow_buckets(batch.at)?,
                data: batch.data,
                attributed: batch.attributed,
            })
        })
        .transpose()?;
    Ok((
        Journal {
            dir,
            source: identity.source,
            disk: Mutex::default(),
            _lock: lock,
        },
        pending,
    ))
}

fn read<T: DeserializeOwned>(path: &Path, limit: usize) -> Result<Option<T>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(metadata.file_type().is_file(), "统计日志条目必须是普通文件");
    ensure!(
        metadata.len() <= (HEADER + limit) as u64,
        "统计日志超过大小上限"
    );
    let mut file = File::open(path)?;
    let mut header = [0; HEADER];
    file.read_exact(&mut header)?;
    ensure!(&header[..MAGIC.len()] == MAGIC, "统计日志格式版本无效");
    let mut body = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut body)?;
    ensure!(body.len() <= limit, "统计日志超过大小上限");
    ensure!(
        header[MAGIC.len()..] == Sha256::digest(&body)[..],
        "统计日志校验失败"
    );
    serde_json::from_slice(&body)
        .map(Some)
        .context("解析统计日志")
}

fn write(dir: &Path, name: &str, value: &impl Serialize, limit: usize) -> Result<()> {
    let mut body = Limited {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut body, value)?;
    let tmp = dir.join(format!("{name}.tmp"));
    match fs::remove_file(&tmp) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(MAGIC)?;
    file.write_all(&Sha256::digest(&body.bytes))?;
    file.write_all(&body.bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, dir.join(name))?;
    sync_dir(dir)
}

fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

struct Limited {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for Limited {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.limit - self.bytes.len() {
            return Err(io::Error::other("统计日志批次超过大小上限"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
