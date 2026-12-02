//! 角色授权文件与服务数据保存在同一节点。

use super::Policy;
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::Path,
};
use uuid::Uuid;

const MAX_BYTES: u64 = 32 * 1024;

pub(super) fn load(path: &Path) -> Result<Policy> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Policy::default()),
        Err(error) => return Err(error).context("打开角色授权文件"),
    };
    let mut contents = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut contents)?;
    ensure!(
        contents.len() as u64 <= MAX_BYTES,
        "角色授权文件超过大小上限"
    );
    serde_json::from_slice(&contents).context("解析角色授权文件")
}

pub(super) fn save(path: &Path, policy: &Policy) -> Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        serde_json::to_writer(&mut file, policy)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.context("原子替换角色授权文件")?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Err(error) = File::open(parent).and_then(|file| file.sync_all())
    {
        tracing::warn!(%error, "同步角色授权目录失败");
    }
    Ok(())
}
