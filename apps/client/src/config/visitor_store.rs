//! 保存客户端自有的访问者定义，独占写入并原子提交完整文档

use super::{MAX_CONFIG_BYTES, MAX_VISITORS, VisitorInput, format};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const VERSION: u32 = 1;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    version: u32,
    visitors: Vec<VisitorInput>,
}

pub(super) async fn resolve(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("本地访问者存储需要指定 JSON 文件名")?;
    ensure!(
        name.ends_with(".json") && valid_file_name(name),
        "本地访问者存储需要使用合法的 .json 文件名"
    );
    Ok(tokio::fs::canonicalize(parent(path))
        .await
        .context("解析本地访问者存储目录")?
        .join(name))
}

pub(super) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) async fn validate_store_path(path: &Path, reserved: &[PathBuf]) -> Result<()> {
    let lock = path.with_extension("json.lock");
    let actual_file = tokio::fs::canonicalize(path).await.ok();
    let actual_lock = tokio::fs::canonicalize(&lock).await.ok();
    for reserved_path in reserved {
        ensure!(
            reserved_path != path && reserved_path != &lock,
            "本地访问者存储与现有配置或凭据冲突"
        );
        if let Ok(canonical) = tokio::fs::canonicalize(reserved_path).await {
            ensure!(
                !path.starts_with(&canonical)
                    && !lock.starts_with(&canonical)
                    && actual_file
                        .as_ref()
                        .is_none_or(|file| !file.starts_with(&canonical))
                    && actual_lock
                        .as_ref()
                        .is_none_or(|file| !file.starts_with(&canonical)),
                "本地访问者存储与现有配置或凭据冲突"
            );
        }
    }
    Ok(())
}

pub(super) async fn resolve_secret(
    store_parent: &Path,
    name: &Path,
    reserved: &[PathBuf],
) -> Result<PathBuf> {
    ensure!(
        name.to_str().is_some_and(valid_file_name),
        "本地访问者密钥只能引用 visitor-secrets 目录中的单个文件名"
    );
    let directory = store_parent.join("visitor-secrets");
    ensure!(
        tokio::fs::symlink_metadata(&directory)
            .await
            .context("读取 visitor-secrets 目录")?
            .is_dir(),
        "visitor-secrets 必须为普通目录"
    );
    let file = directory.join(name);
    ensure!(
        tokio::fs::symlink_metadata(&file)
            .await
            .context("读取本地访问者密钥文件")?
            .is_file(),
        "本地访问者密钥必须为普通文件"
    );
    let file = tokio::fs::canonicalize(file)
        .await
        .context("解析本地访问者密钥文件")?;
    let directory = tokio::fs::canonicalize(directory).await?;
    ensure!(
        file.parent() == Some(directory.as_path()),
        "本地访问者密钥必须位于 visitor-secrets 目录"
    );
    for other in reserved {
        if let Ok(canonical) = tokio::fs::canonicalize(other).await {
            ensure!(
                !file.starts_with(canonical),
                "本地访问者密钥与其他配置或凭据冲突"
            );
        }
    }
    Ok(file)
}

fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub async fn read(path: &Path) -> Result<Vec<VisitorInput>> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => ensure!(metadata.is_file(), "本地访问者存储必须为普通文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("读取本地访问者存储"),
    }
    let store: Store = format::parse(path).await?;
    ensure!(store.version == VERSION, "本地访问者存储版本不受支持");
    ensure!(
        store.visitors.len() <= MAX_VISITORS,
        "本地访问者存储超过数量上限"
    );
    Ok(store.visitors)
}

/// 专用锁文件保持不变，使锁在数据文件原子替换后继续有效
pub async fn claim(path: &Path) -> Result<File> {
    let lock = path.with_extension("json.lock");
    tokio::task::spawn_blocking(move || {
        verify_regular_if_present(&lock, "本地访问者存储锁")?;
        let file = open_new(false).open(lock).context("打开本地访问者存储锁")?;
        file.try_lock()
            .context("本地访问者存储正在被其他进程使用")?;
        Ok(file)
    })
    .await?
}

pub async fn stage(path: &Path, visitors: &[VisitorInput]) -> Result<PendingWrite> {
    #[derive(Serialize)]
    struct Document<'a> {
        version: u32,
        visitors: &'a [VisitorInput],
    }
    let bytes = serde_json::to_vec(&Document {
        version: VERSION,
        visitors,
    })?;
    ensure!(
        (bytes.len() as u64) < MAX_CONFIG_BYTES,
        "本地访问者存储超过 256 KiB"
    );
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = path.with_extension(format!("json.{}.{sequence}.tmp", std::process::id()));
        let mut file = open_new(true)
            .open(&temporary)
            .context("创建本地访问者存储临时文件")?;
        let pending = PendingWrite {
            temporary,
            target: path,
        };
        let written = file
            .write_all(&bytes)
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all());
        drop(file);
        written.context("写入本地访问者存储临时文件")?;
        Ok(pending)
    })
    .await?
}

pub struct PendingWrite {
    temporary: PathBuf,
    target: PathBuf,
}

impl PendingWrite {
    pub async fn commit(self) -> Result<()> {
        tokio::task::spawn_blocking(move || {
            verify_regular_if_present(&self.target, "本地访问者存储")?;
            fs::rename(&self.temporary, &self.target).context("提交本地访问者存储")?;
            #[cfg(unix)]
            if let Err(error) = File::open(parent(&self.target)).and_then(|dir| dir.sync_all()) {
                // 文件已完成替换，目录同步失败时仍按已提交状态发布
                tracing::warn!(%error, "同步本地访问者存储目录失败");
            }
            Ok(())
        })
        .await?
    }
}

impl Drop for PendingWrite {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary);
    }
}

fn open_new(exclusive: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .read(true)
        .create(true)
        .create_new(exclusive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn verify_regular_if_present(path: &Path, role: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(metadata.is_file(), "{role}必须为普通文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
