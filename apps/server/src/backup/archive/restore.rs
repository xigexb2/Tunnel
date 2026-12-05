//! 按备份格式验证归档，在空暂存目录内恢复普通文件与目录。

use super::super::restore_files::reserved_entry;
use super::{
    DATA, DATABASE, FORMAT_VERSION, HashRead, LOGS, MANIFEST, MAX_MANIFEST, MAX_PATH, Manifest,
    begin_member, source, validate_path,
};
use anyhow::{Context, Result, ensure};
use cap_fs_ext::DirExt;
use cap_std::fs::{Dir, DirBuilder};
use flate2::bufread::GzDecoder;
use sha2::{Digest, Sha256};
use std::{
    io::{self, BufRead, BufReader, Read, Seek},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};
use tar::Archive;

/// 校验期望大小、摘要和数据库类型，在独立暂存目录中解压普通文件及目录
pub(in crate::backup) fn extract(
    archive: &Path,
    stage: &Path,
    engine: &str,
    expected_size: u64,
    expected_digest: &str,
) -> Result<()> {
    let stage = source::open_root(stage).context("打开恢复暂存目录")?;
    ensure!(stage.entries()?.next().is_none(), "恢复暂存目录须为空");
    let mut input = source::open_input(archive)?.into_std();
    ensure!(input.metadata()?.len() == expected_size, "备份归档长度不符");
    let mut initial = Sha256::new();
    let input_limit = expected_size.checked_add(1).context("备份归档大小无效")?;
    ensure!(
        io::copy(&mut (&mut input).take(input_limit), &mut initial)? == expected_size
            && format!("{:x}", initial.finalize()) == expected_digest,
        "备份归档与已登记摘要不一致"
    );
    input.rewind()?;
    // 解析时再次计算压缩流摘要，确保实际解码的数据与登记一致。
    let mut compressed = Sha256::new();
    let reader = HashRead::new(input.take(input_limit), &mut compressed);
    extract_members(GzDecoder::new(BufReader::new(reader)), &stage, engine)?;
    ensure!(
        format!("{:x}", compressed.finalize()) == expected_digest,
        "备份归档在校验后发生变化"
    );
    Ok(())
}

fn extract_members<R: Read>(
    decoder: GzDecoder<BufReader<R>>,
    stage: &Dir,
    engine: &str,
) -> Result<()> {
    let mut archive = Archive::new(decoder);
    let mut digest = Sha256::new();
    let mut manifest = None::<Manifest>;
    let mut long_name = None::<String>;
    let mut database_done = false;
    let mut data_done = false;
    let mut logs_done = false;
    for entry in archive.entries()?.raw(true) {
        let mut entry = entry.context("读取备份成员")?;
        ensure!(manifest.is_none(), "备份清单须为归档末项");
        let kind = entry.header().entry_type();
        let size = entry.size();
        if kind.is_gnu_longname() {
            ensure!(
                long_name.is_none() && size <= MAX_PATH as u64 + 1,
                "备份长文件名无效"
            );
            let mut bytes = Vec::with_capacity(size as usize);
            entry.read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 == size && bytes.pop() == Some(0),
                "备份长文件名缺损"
            );
            long_name = Some(String::from_utf8(bytes).context("备份文件名须为 UTF-8")?);
            continue;
        }
        ensure!(kind.is_file() || kind.is_dir(), "备份包含不支持的成员类型");
        let path_bytes = entry.path_bytes();
        let path = match &long_name {
            Some(long) => long.as_str(),
            None => std::str::from_utf8(&path_bytes).context("备份文件名须为 UTF-8")?,
        };
        validate_path(path)?;
        if path == MANIFEST {
            ensure!(
                long_name.is_none() && kind.is_file() && size <= MAX_MANIFEST,
                "备份清单无效"
            );
            let mut body = Vec::with_capacity(size as usize);
            entry.read_to_end(&mut body)?;
            ensure!(body.len() as u64 == size, "备份清单缺损");
            manifest = Some(serde_json::from_slice(&body)?);
            continue;
        }
        match path {
            DATABASE => {
                ensure!(
                    !database_done && kind.is_file() && size > 0,
                    "数据库快照无效"
                );
                database_done = true;
            }
            DATA => {
                ensure!(!data_done && kind.is_dir(), "数据目录无效");
                data_done = true;
            }
            LOGS => {
                ensure!(!logs_done && kind.is_dir(), "日志目录无效");
                logs_done = true;
            }
            _ => {
                let (root, relative) = path.split_once('/').context("备份成员路径无效")?;
                let name = relative.split('/').next().context("备份成员路径无效")?;
                ensure!(
                    ((data_done && root == DATA) || (logs_done && root == LOGS))
                        && !reserved_entry(name, root == LOGS),
                    "备份成员位于允许的目录之外"
                );
            }
        }
        let mode = entry.header().mode()?;
        let mtime = entry.header().mtime()?;
        let directory = kind.is_dir();
        ensure!(
            if directory {
                size == 0 && mode == 0o700 && mtime == 0
            } else {
                matches!(mode, 0o600 | 0o700)
            },
            "备份成员的权限或大小无效"
        );
        begin_member(&mut digest, path, directory, size, mode, mtime);
        let (parent, name) = destination(stage, path)?;
        if directory {
            create_directory(&parent, name)?;
        } else {
            let mut options = source::private_options();
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                options.mode(mode);
            }
            let file = parent.open_with(name, options.write(true).create_new(true))?;
            let mut file = file.into_std();
            let mut content = HashRead::new(&mut entry, &mut digest);
            ensure!(
                io::copy(&mut content, &mut file)? == size,
                "备份文件内容缺损"
            );
            let modified = UNIX_EPOCH
                .checked_add(Duration::from_secs(mtime))
                .context("备份时间无效")?;
            file.set_modified(modified)?;
            file.sync_all()?;
        }
        long_name = None;
    }
    let manifest = manifest.context("缺少备份清单")?;
    ensure!(
        long_name.is_none() && database_done && data_done && logs_done,
        "备份内容不完整"
    );
    ensure!(
        manifest.version == FORMAT_VERSION && manifest.engine == engine,
        "备份格式或数据库类型与当前部署不匹配"
    );
    ensure!(
        manifest.sha256 == format!("{:x}", digest.finalize()),
        "备份内容完整性校验失败"
    );
    // tar 迭代结束时已读取第一个空块。继续读取以验证终止标记和 gzip 校验尾。
    let mut decoder = archive.into_inner();
    let mut end = [0; 512];
    decoder.read_exact(&mut end)?;
    ensure!(end.iter().all(|byte| *byte == 0), "备份终止标记无效");
    ensure!(
        decoder.read(&mut [0])? == 0 && decoder.into_inner().fill_buf()?.is_empty(),
        "备份含附加数据"
    );
    Ok(())
}

fn destination<'a>(stage: &Dir, path: &'a str) -> Result<(Dir, &'a str)> {
    let mut directory = stage.try_clone()?;
    let (parents, name) = path.rsplit_once('/').unwrap_or(("", path));
    for part in parents.split('/').filter(|part| !part.is_empty()) {
        directory = directory.open_dir_nofollow(part)?;
    }
    Ok((directory, name))
}

fn create_directory(parent: &Dir, name: &str) -> Result<()> {
    let builder = DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use cap_std::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    parent.create_dir_with(name, &builder)?;
    Ok(())
}
