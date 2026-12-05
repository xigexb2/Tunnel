//! 使用受限目录句柄读取源文件，限制读取长度以应对追加日志。

use super::super::restore_files::reserved_entry;
use super::{
    DATA, DATABASE, FORMAT_VERSION, HashRead, LOGS, MANIFEST, Manifest, begin_member,
    validate_component, validate_path,
};
use anyhow::{Context, Result, ensure};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, File, Metadata, OpenOptions},
};
use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, BufWriter, Read},
    path::Path,
    time::UNIX_EPOCH,
};
use tar::{Builder, EntryType, Header};

/// 按当前格式流式打包 SQL、数据和日志，并通过临时归档发布完整文件
pub(in crate::backup) fn create(
    output: &Path,
    sql: &Path,
    data: &Path,
    logs: &Path,
    backup_root: &Path,
    engine: &str,
) -> Result<()> {
    let (destination, name) = split_path(output)?;
    let backup_root = fs::canonicalize(backup_root).context("定位备份存储目录")?;
    let data_path = fs::canonicalize(data).context("定位数据目录")?;
    let logs_path = fs::canonicalize(logs).context("定位日志目录")?;
    ensure!(
        !data_path.starts_with(&backup_root)
            && !logs_path.starts_with(&backup_root)
            && !data_path.starts_with(&logs_path)
            && !logs_path.starts_with(&data_path),
        "备份、数据及日志目录冲突"
    );
    let (sql_parent, sql_name) = split_path(sql)?;
    let sql = open_file(&sql_parent, sql_name).context("打开数据库 SQL 快照")?;
    let data = open_root(data).context("打开数据目录")?;
    let logs = open_root(logs).context("打开日志目录")?;
    let file = destination.open_with(name, private_options().write(true).create_new(true))?;
    let result = (|| {
        let mut archive = Builder::new(GzEncoder::new(
            BufWriter::new(file.into_std()),
            Compression::fast(),
        ));
        let mut digest = Sha256::new();
        append_file(&mut archive, &mut digest, DATABASE, sql)?;
        append_tree(
            &mut archive,
            &mut digest,
            &data,
            &data_path,
            DATA,
            &backup_root,
        )?;
        append_tree(
            &mut archive,
            &mut digest,
            &logs,
            &logs_path,
            LOGS,
            &backup_root,
        )?;
        let manifest = Manifest {
            version: FORMAT_VERSION,
            engine: engine.to_owned(),
            sha256: format!("{:x}", digest.finalize()),
        };
        let manifest = serde_json::to_vec(&manifest)?;
        archive.append_data(
            &mut header(false, manifest.len() as u64, 0o600, 0),
            MANIFEST,
            manifest.as_slice(),
        )?;
        archive.into_inner()?.finish()?.into_inner()?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = destination.remove_file(name);
    }
    result
}

fn append_tree<W: io::Write>(
    archive: &mut Builder<W>,
    digest: &mut Sha256,
    directory: &Dir,
    absolute: &Path,
    member: &str,
    backup_root: &Path,
) -> Result<()> {
    validate_path(member)?;
    begin_member(digest, member, true, 0, 0o700, 0);
    archive.append_data(&mut header(true, 0, 0o700, 0), member, io::empty())?;
    for entry in directory.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let path = absolute.join(&name);
        if path == backup_root {
            continue;
        }
        let name = name.to_str().context("备份文件名须为 UTF-8")?;
        validate_component(name)?;
        if matches!(member, DATA | LOGS) && reserved_entry(name, member == LOGS) {
            continue;
        }
        let member = format!("{member}/{name}");
        validate_path(&member)?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            let child = directory.open_dir_nofollow(name)?;
            ensure_regular(&child.dir_metadata()?, true)?;
            append_tree(archive, digest, &child, &path, &member, backup_root)?;
        } else {
            ensure!(kind.is_file(), "备份源含非普通文件");
            append_file(
                archive,
                digest,
                &member,
                open_file(directory, name.as_ref())?,
            )?;
        }
    }
    Ok(())
}

fn append_file<W: io::Write>(
    archive: &mut Builder<W>,
    digest: &mut Sha256,
    member: &str,
    file: File,
) -> Result<()> {
    let metadata = file.metadata()?;
    ensure_regular(&metadata, false)?;
    let mode = mode(&metadata);
    let mtime = metadata
        .modified()?
        .into_std()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_secs());
    let size = metadata.len();
    begin_member(digest, member, false, size, mode, mtime);
    let mut data = HashRead::new(file.take(size), digest);
    archive.append_data(&mut header(false, size, mode, mtime), member, &mut data)?;
    ensure!(data.count == size, "备份期间源文件被截短");
    Ok(())
}

fn header(directory: bool, size: u64, mode: u32, mtime: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(if directory {
        EntryType::Directory
    } else {
        EntryType::Regular
    });
    header.set_size(size);
    header.set_mode(mode);
    header.set_mtime(mtime);
    header.set_uid(0);
    header.set_gid(0);
    header
}

#[cfg(unix)]
fn mode(metadata: &Metadata) -> u32 {
    use cap_std::fs::PermissionsExt;
    0o600 | (metadata.permissions().mode() & 0o100)
}

#[cfg(not(unix))]
fn mode(_: &Metadata) -> u32 {
    0o600
}

/// 打开源根目录句柄，限制递归遍历始终在当前目录树内
pub(super) fn open_root(path: &Path) -> Result<Dir> {
    let (parent, name) = split_path(path)?;
    let directory = parent.open_dir_nofollow(name)?;
    ensure_regular(&directory.dir_metadata()?, true)?;
    Ok(directory)
}

fn split_path(path: &Path) -> Result<(Dir, &std::ffi::OsStr)> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().context("备份路径缺少文件名")?;
    Ok((Dir::open_ambient_dir(parent, ambient_authority())?, name))
}

/// 以不跟随最终符号链接的方式打开普通源文件
pub(super) fn open_input(path: &Path) -> Result<File> {
    let (directory, name) = split_path(path)?;
    open_file(&directory, name)
}

fn open_file(directory: &Dir, name: &std::ffi::OsStr) -> Result<File> {
    let file = directory.open_with(name, private_options().read(true))?;
    ensure_regular(&file.metadata()?, false)?;
    Ok(file)
}

/// 提供私有权限和禁止跟随符号链接的打开选项，由调用端选择读写和创建方式
pub(super) fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    options
}

fn ensure_regular(metadata: &Metadata, directory: bool) -> Result<()> {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        ensure!(
            metadata.file_attributes() & REPARSE_POINT == 0,
            "备份路径含重解析点"
        );
    }
    let regular = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    ensure!(regular, "备份路径类型无效");
    Ok(())
}
