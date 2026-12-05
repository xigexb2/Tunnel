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

/// 返回数据卷的私有 secrets 子路径，可按需创建父目录
pub(crate) fn default_path(data: &Path, name: &str, create: bool) -> Result<PathBuf> {
    Ok(directory(data, create)?.join(name))
}

/// 检查文件系统目录项是否存在，仅把路径缺失作为否定结果
pub(crate) fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// 创建私有目录并验证其类型和本机权限
pub(crate) fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    DirBuilder::new().create(path)
}

/// 拒绝符号链接等异常目录项，并校验真实目录权限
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

/// 同步 Unix 目录元数据以持久化创建、删除或重命名操作
pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
