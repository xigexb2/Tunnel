//! 复制和移动本地恢复条目，同时同步写入结果。

use anyhow::{Context, Result, ensure};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{ambient_authority, fs::Dir};
use std::{fs, io, path::Path};

use crate::secret_storage::{
    create_private_directory, ensure_private_directory, exists, sync_directory,
};

fn root_dir(path: &Path) -> Result<Dir> {
    let canonical = super::canonical_directory(path)?;
    Ok(Dir::open_ambient_dir(canonical, ambient_authority())?)
}

/// 复制已经过清单校验的条目并同步目标目录
pub(super) fn copy_staged(source: &Path, target: &Path, names: &[String]) -> Result<()> {
    let source = root_dir(source)?;
    let directory = Dir::open_ambient_dir(target, ambient_authority())?;
    for name in names {
        copy_entry(&source, &directory, target, name)?;
    }
    Ok(())
}

/// 移动同一文件系统的目录条目，并同步源、目标目录
pub(super) fn move_entries(source: &Path, target: &Path, names: &[String]) -> Result<()> {
    for name in names {
        let from = source.join(name);
        let to = target.join(name);
        if exists(&from)? {
            ensure!(!exists(&to)?, "恢复目标发生变化 {name}");
            fs::rename(&from, &to).with_context(|| format!("移动恢复条目 {name}"))?;
        } else {
            ensure!(exists(&to)?, "恢复清单缺少条目 {name}");
        }
    }
    // 重放时也同步目录，确保上次中断前已执行的重命名全部落盘。
    sync_directory(source)?;
    sync_directory(target)
}

/// 移除可回收的恢复阶段目录，路径存在但类型异常时返回错误
pub(super) fn remove_slot(path: &Path) -> Result<()> {
    if exists(path)? {
        ensure_private_directory(path)?;
        fs::remove_dir_all(path).context("清理文件恢复暂存目录")?;
    }
    Ok(())
}

/// 删除可选恢复标记，不存在视为已完成
pub(super) fn remove_file_if_present(path: &Path) -> Result<()> {
    if exists(path)? {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn copy_entry(source: &Dir, target: &Dir, target_path: &Path, name: &str) -> Result<()> {
    let entry = source.symlink_metadata(name)?;
    let path = target_path.join(name);
    if entry.is_dir() {
        let source = source.open_dir_nofollow(name)?;
        create_private_directory(&path)?;
        let target = target.open_dir_nofollow(name)?;
        for entry in source.entries()? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("恢复条目名必须是 UTF-8"))?;
            copy_entry(&source, &target, &path, &name)?;
        }
        sync_directory(&path)?;
    } else {
        ensure!(entry.is_file(), "恢复副本必须由普通文件和目录组成");
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        #[cfg(unix)]
        cap_std::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
        let mut input = source.open_with(name, &options)?;
        let metadata = input.metadata()?;
        ensure!(metadata.is_file(), "恢复副本条目已变化");
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use cap_std::fs::PermissionsExt;
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600 | (metadata.permissions().mode() & 0o100));
        }
        let mut output = options.open(path)?;
        io::copy(&mut input, &mut output)?;
        if let Ok(modified) = metadata.modified() {
            output.set_modified(modified.into_std())?;
        }
        output.sync_all()?;
    }
    Ok(())
}
