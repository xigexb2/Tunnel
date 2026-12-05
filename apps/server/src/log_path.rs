//! 在打开文件日志前保证 SQLite 数据目录只承载数据库文件

use std::{
    fs,
    io::{self, ErrorKind},
    path::{self, Component, Path, PathBuf},
};

/// 校验日志目录并返回实际写入位置，失败时调用方仅输出到控制台
pub(crate) fn outside_sqlite(data: &Path, log: &Path) -> io::Result<PathBuf> {
    let data = resolve_directory(data)?;
    let log = resolve_directory(log)?;
    if is_within(&log, &data) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "日志目录必须位于 SQLite 数据目录之外",
        ));
    }
    Ok(log)
}

/// 从根目录逐段解析已有目录，保留缺失的普通组件且从不创建目录
fn resolve_directory(path: &Path) -> io::Result<PathBuf> {
    let absolute = path::absolute(path)?;
    let root = absolute
        .ancestors()
        .last()
        .ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))?;
    let mut resolved = root.canonicalize()?;
    for component in absolute.components().skip(root.components().count()) {
        match component {
            Component::Normal(name) => {
                resolved.push(name);
                match fs::symlink_metadata(&resolved) {
                    Ok(_) => {
                        let target = resolved.canonicalize()?;
                        if !target.metadata()?.is_dir() {
                            return Err(io::Error::from(ErrorKind::NotADirectory));
                        }
                        resolved = target;
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            Component::ParentDir => {
                resolved.pop();
            }
            _ => {}
        }
    }
    Ok(resolved)
}

fn is_within(path: &Path, parent: &Path) -> bool {
    #[cfg(windows)]
    {
        // 尚未创建的目录组件未被 canonicalize 统一大小写，Windows 仍可能位于同一目录
        let parent = parent.as_os_str().to_string_lossy().to_uppercase();
        path.ancestors()
            .any(|entry| entry.as_os_str().to_string_lossy().to_uppercase() == parent)
    }
    #[cfg(not(windows))]
    path.starts_with(parent)
}
