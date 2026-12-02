//! 以同目录原子替换保存本节点安全策略

use super::SecurityPolicyDocument;
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::Path,
};
use uuid::Uuid;

const MAX_BYTES: u64 = 8192;

pub(super) fn load(path: &Path) -> Result<SecurityPolicyDocument> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(SecurityPolicyDocument::default());
        }
        Err(error) => return Err(error).context("打开管理入口安全策略文件"),
    };
    let mut contents = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut contents)?;
    ensure!(
        contents.len() as u64 <= MAX_BYTES,
        "管理入口安全策略文件超过大小上限"
    );
    serde_json::from_slice(&contents).context("解析管理入口安全策略文件")
}

pub(super) fn save(path: &Path, document: SecurityPolicyDocument) -> Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        serde_json::to_writer(&mut file, &document)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.context("原子替换管理入口安全策略文件")?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Err(error) = File::open(parent).and_then(|file| file.sync_all())
    {
        // 重命名已提交，保持内存策略与磁盘路径一致
        tracing::warn!(%error, "同步管理入口安全策略目录失败");
    }
    Ok(())
}
