//! 本地配置存储共用的路径校验、跨进程锁和原子写入

use super::MAX_CONFIG_BYTES;
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(super) async fn resolve(path: &Path, label: &str) -> Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("{label}需要指定 JSON 文件名"))?;
    ensure!(
        name.ends_with(".json") && valid_file_name(name),
        "{label}需要使用合法的 .json 文件名"
    );
    Ok(tokio::fs::canonicalize(parent(path))
        .await
        .with_context(|| format!("解析{label}目录"))?
        .join(name))
}

pub(super) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) async fn validate_store_path(
    path: &Path,
    reserved: &[PathBuf],
    label: &str,
) -> Result<()> {
    let lock = path.with_extension("json.lock");
    let actual_file = tokio::fs::canonicalize(path).await.ok();
    let actual_lock = tokio::fs::canonicalize(&lock).await.ok();
    for reserved_path in reserved {
        ensure!(
            reserved_path != path && reserved_path != &lock,
            "{label}与现有配置或凭据冲突"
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
                "{label}与现有配置或凭据冲突"
            );
        }
    }
    Ok(())
}

pub(super) fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// 专用锁文件保持不变，使锁在数据文件原子替换后继续有效
pub async fn claim(path: &Path, label: &'static str) -> Result<File> {
    let lock = path.with_extension("json.lock");
    tokio::task::spawn_blocking(move || {
        verify_regular_if_present(&lock, label)?;
        let file = open_new(false)
            .open(lock)
            .with_context(|| format!("打开{label}锁"))?;
        file.try_lock()
            .with_context(|| format!("{label}正在被其他进程使用"))?;
        Ok(file)
    })
    .await?
}

pub(super) async fn stage(
    path: &Path,
    bytes: Vec<u8>,
    label: &'static str,
) -> Result<PendingWrite> {
    ensure!(
        (bytes.len() as u64) < MAX_CONFIG_BYTES,
        "{label}超过 256 KiB"
    );
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = path.with_extension(format!("json.{}.{sequence}.tmp", std::process::id()));
        let mut file = open_new(true)
            .open(&temporary)
            .with_context(|| format!("创建{label}临时文件"))?;
        let pending = PendingWrite {
            temporary,
            target: path,
            label,
        };
        let written = file
            .write_all(&bytes)
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all());
        drop(file);
        written.with_context(|| format!("写入{label}临时文件"))?;
        Ok(pending)
    })
    .await?
}

pub struct PendingWrite {
    temporary: PathBuf,
    target: PathBuf,
    label: &'static str,
}

impl PendingWrite {
    pub async fn commit(self) -> Result<()> {
        tokio::task::spawn_blocking(move || {
            verify_regular_if_present(&self.target, self.label)?;
            fs::rename(&self.temporary, &self.target)
                .with_context(|| format!("提交{}", self.label))?;
            #[cfg(unix)]
            if let Err(error) = File::open(parent(&self.target)).and_then(|dir| dir.sync_all()) {
                // 文件已完成替换，目录同步失败时仍按已提交状态发布
                tracing::warn!(%error, store = self.label, "同步本地存储目录失败");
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
