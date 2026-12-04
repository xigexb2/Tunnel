//! 外观设置及图片存入同一份有界快照，一次提交。

use super::{Document, MAX_BODY_BYTES};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::Path,
};
use uuid::Uuid;

pub(super) fn load(path: &Path) -> Result<Document> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Document::default()),
        Err(error) => return Err(error).context("打开管理台外观设置"),
    };
    ensure!(file.metadata()?.is_file(), "管理台外观设置须为普通文件");
    let max = MAX_BODY_BYTES as u64;
    let mut contents = Vec::new();
    file.take(max + 1).read_to_end(&mut contents)?;
    ensure!(
        contents.len() as u64 <= max,
        "管理台外观设置文件超过大小上限"
    );
    serde_json::from_slice(&contents).context("解析管理台外观设置")
}

pub(super) fn save(path: &Path, document: &Document) -> Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        serde_json::to_writer(&mut file, document)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.context("替换管理台外观设置文件")?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Err(error) = File::open(parent).and_then(|file| file.sync_all())
    {
        tracing::warn!(%error, "同步管理台外观目录失败");
    }
    Ok(())
}
