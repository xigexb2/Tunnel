//! 保存客户端自有的访问者定义

use super::{MAX_VISITORS, VisitorInput, format, store_file};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    fs::File,
    io::ErrorKind,
    path::{Path, PathBuf},
};

const LABEL: &str = "本地访问者存储";
const VERSION: u32 = 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    version: u32,
    visitors: Vec<VisitorInput>,
}

pub(super) async fn resolve(path: &Path) -> Result<PathBuf> {
    store_file::resolve(path, LABEL).await
}

pub(super) async fn validate_store_path(path: &Path, reserved: &[PathBuf]) -> Result<()> {
    store_file::validate_store_path(path, reserved, LABEL).await
}

pub(super) async fn resolve_secret(
    store_parent: &Path,
    name: &Path,
    reserved: &[PathBuf],
) -> Result<PathBuf> {
    ensure!(
        name.to_str().is_some_and(store_file::valid_file_name),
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

pub async fn claim(path: &Path) -> Result<File> {
    store_file::claim(path, LABEL).await
}

pub async fn stage(path: &Path, visitors: &[VisitorInput]) -> Result<store_file::PendingWrite> {
    #[derive(serde::Serialize)]
    struct Document<'a> {
        version: u32,
        visitors: &'a [VisitorInput],
    }
    let bytes = serde_json::to_vec(&Document {
        version: VERSION,
        visitors,
    })?;
    store_file::stage(path, bytes, LABEL).await
}
