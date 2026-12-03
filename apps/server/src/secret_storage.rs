//! 持久化安全材料统一保存在数据目录的 secrets 子目录。

use anyhow::{Context, Result, ensure};
#[cfg(unix)]
use std::fs::File;
use std::{
    fs::{self, DirBuilder},
    io::ErrorKind,
    path::{Path, PathBuf},
};

fn directory(data: &Path, create: bool) -> Result<PathBuf> {
    let directory = data.join("secrets");
    if create && !exists(&directory)? {
        fs::create_dir_all(data).context("创建数据目录")?;
        match create_private_directory(&directory) {
            Ok(()) => sync_directory(data)?,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("创建密钥目录"),
        }
    }
    ensure_private_directory(&directory)
        .with_context(|| format!("打开密钥目录 {}", directory.display()))?;
    Ok(directory)
}

pub(crate) fn default_path(data: &Path, name: &str, create: bool) -> Result<PathBuf> {
    let previous = data.join(name);
    if exists(&previous)? {
        let current = data.join("secrets").join(name);
        ensure!(
            !exists(&current)?,
            "新旧安全材料同时存在 {} 和 {}，请核对原材料后保留一个副本",
            previous.display(),
            current.display()
        );
        anyhow::bail!(
            "安全材料仍在原位置 {}，请移至 {}",
            previous.display(),
            current.display()
        );
    }
    Ok(directory(data, create)?.join(name))
}

pub(crate) fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    DirBuilder::new().create(path)
}

pub(crate) fn ensure_private_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_dir(), "安全材料目录必须为普通目录");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "安全材料目录只能由服务账号访问"
        );
    }
    Ok(())
}

pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
