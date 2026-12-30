//! 备份归档仅包含数据库 SQL 和格式清单，以固定成员名读取和恢复。

use anyhow::{Context, Result, ensure};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, File, OpenOptions},
};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write},
    path::Path,
};
use tar::{Archive, Builder, EntryType, Header};
use tokio_util::sync::CancellationToken;

pub(super) const DATABASE: &str = "database.sql";
const MANIFEST: &str = "manifest.json";
const FORMAT_VERSION: u32 = 1;
const MAX_MANIFEST: u64 = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    engine: String,
    sha256: String,
}

/// 按同引擎数据库格式生成归档。归档尚未登记时可由任务恢复逻辑清理
pub(super) fn create(
    output: &Path,
    sql: &Path,
    engine: &str,
    stop: &CancellationToken,
) -> Result<(u64, String)> {
    let mut source = open_input(sql)?;
    let size = source.metadata()?.len();
    let (directory, name) = split_path(output)?;
    let file = directory.open_with(name, private_options().write(true).create_new(true))?;
    let mut tar = Builder::new(GzEncoder::new(
        BufWriter::new(file.into_std()),
        Compression::fast(),
    ));
    let mut digest = Sha256::new();
    let mut sql = HashRead {
        inner: CancelRead {
            inner: (&mut source).take(size),
            stop,
        },
        digest: &mut digest,
        count: 0,
    };
    tar.append_data(&mut header(size), DATABASE, &mut sql)?;
    ensure!(sql.count == size && size != 0, "数据库 SQL 快照不完整");
    let manifest = serde_json::to_vec(&Manifest {
        version: FORMAT_VERSION,
        engine: engine.into(),
        sha256: data_encoding::HEXLOWER.encode(&digest.finalize()),
    })?;
    tar.append_data(
        &mut header(manifest.len() as u64),
        MANIFEST,
        manifest.as_slice(),
    )?;
    tar.into_inner()?.finish()?.into_inner()?.sync_all()?;
    crate::secret_storage::sync_directory(output.parent().context("缺少备份目录")?)?;
    hash_stream(CancelRead {
        inner: open_input(output)?,
        stop,
    })
}

/// 通过同一读取适配器计算归档摘要和实际字节数，避免将整个归档载入内存。
fn hash_stream(inner: impl Read) -> Result<(u64, String)> {
    let mut hash = Sha256::new();
    let mut input = HashRead {
        inner,
        digest: &mut hash,
        count: 0,
    };
    let size = io::copy(&mut input, &mut io::sink())?;
    Ok((size, data_encoding::HEXLOWER.encode(&hash.finalize())))
}

/// 校验归档长度、摘要和数据库驱动，仅解出固定名称的普通 SQL 文件
pub(super) fn extract(
    input: &Path,
    stage: &Path,
    engine: &str,
    size: u64,
    digest: &str,
) -> Result<()> {
    extract_inner(input, stage, engine, size, Some(digest)).map(|_| ())
}

/// 允许从可信对象存储直接恢复，仍验证清单的 SQL 摘要及归档读取前后一致性。
pub(super) fn extract_cold(
    input: &Path,
    stage: &Path,
    engine: &str,
    size: u64,
    digest: Option<&str>,
) -> Result<String> {
    extract_inner(input, stage, engine, size, digest)
}

fn extract_inner(
    input: &Path,
    stage: &Path,
    engine: &str,
    size: u64,
    digest: Option<&str>,
) -> Result<String> {
    let mut file = open_input(input)?.into_std();
    ensure!(file.metadata()?.len() == size, "备份归档长度不符");
    let limit = size.checked_add(1).context("备份归档大小无效")?;
    let (read, actual_digest) = hash_stream((&mut file).take(limit))?;
    ensure!(read == size, "备份归档读取长度不符");
    ensure!(
        digest.is_none_or(|expected| expected == actual_digest),
        "备份归档与已登记摘要不一致"
    );
    file.rewind()?;
    let (parent, name) = split_path(stage)?;
    let stage = parent.open_dir_nofollow(name)?;
    let mut decoded_digest = Sha256::new();
    let compressed = HashRead {
        inner: file.take(limit),
        digest: &mut decoded_digest,
        count: 0,
    };
    extract_members(GzDecoder::new(BufReader::new(compressed)), &stage, engine)?;
    ensure!(
        data_encoding::HEXLOWER.encode(&decoded_digest.finalize()) == actual_digest,
        "备份归档在校验后发生变化"
    );
    Ok(actual_digest)
}

fn extract_members<R: Read>(
    decoder: GzDecoder<BufReader<R>>,
    stage: &Dir,
    engine: &str,
) -> Result<()> {
    let mut archive = Archive::new(decoder);
    let mut sql_hash = Sha256::new();
    {
        let mut members = archive.entries()?.raw(true);
        let mut sql = members.next().context("缺少数据库快照")??;
        member(&sql, DATABASE)?;
        let size = sql.size();
        ensure!(size > 0, "数据库快照无效");
        let mut file = stage.open_with(DATABASE, private_options().write(true).create_new(true))?;
        let mut input = HashRead {
            inner: &mut sql,
            digest: &mut sql_hash,
            count: 0,
        };
        ensure!(io::copy(&mut input, &mut file)? == size, "数据库快照不完整");
        file.flush()?;
        file.sync_all()?;
        let mut manifest = members.next().context("缺少备份清单")??;
        member(&manifest, MANIFEST)?;
        ensure!(manifest.size() <= MAX_MANIFEST, "备份清单大小无效");
        let mut bytes = Vec::with_capacity(manifest.size() as usize);
        manifest.read_to_end(&mut bytes)?;
        let manifest: Manifest = serde_json::from_slice(&bytes)?;
        ensure!(
            manifest.version == FORMAT_VERSION && manifest.engine == engine,
            "备份格式或数据库类型与当前部署不匹配"
        );
        ensure!(
            manifest.sha256 == data_encoding::HEXLOWER.encode(&sql_hash.finalize()),
            "备份内容完整性校验失败"
        );
        ensure!(members.next().is_none(), "备份含有额外成员");
    }
    // tar 迭代已消费第一个结束块。继续检查第二个结束块、gzip 尾和压缩源长度。
    let mut decoder = archive.into_inner();
    let mut end = [0; 512];
    decoder.read_exact(&mut end)?;
    ensure!(end.iter().all(|byte| *byte == 0), "备份终止标记无效");
    ensure!(
        decoder.read(&mut [0])? == 0 && decoder.into_inner().fill_buf()?.is_empty(),
        "备份含有附加数据"
    );
    Ok(())
}

fn member<R: Read>(entry: &tar::Entry<'_, R>, name: &str) -> Result<()> {
    ensure!(
        entry.header().entry_type().is_file() && entry.path_bytes() == name.as_bytes(),
        "备份成员类型或名称无效"
    );
    Ok(())
}

fn header(size: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(size);
    header.set_mode(0o600);
    header.set_mtime(0);
    header
}

fn split_path(path: &Path) -> Result<(Dir, &std::ffi::OsStr)> {
    let parent = path.parent().context("备份路径缺少父目录")?;
    let name = path.file_name().context("备份路径缺少文件名")?;
    Ok((Dir::open_ambient_dir(parent, ambient_authority())?, name))
}

fn open_input(path: &Path) -> Result<File> {
    let (parent, name) = split_path(path)?;
    let file = parent.open_with(name, private_options().read(true))?;
    ensure!(file.metadata()?.is_file(), "备份路径必须是普通文件");
    Ok(file)
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    options
}

struct HashRead<'a, R> {
    inner: R,
    digest: &'a mut Sha256,
    count: u64,
}

/// 业务运行时退出时，在读取下一批数据前停止压缩或摘要计算。
struct CancelRead<'a, R> {
    inner: R,
    stop: &'a CancellationToken,
}

impl<R: Read> Read for CancelRead<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.stop.is_cancelled() {
            return Err(io::Error::other("备份任务已取消"));
        }
        self.inner.read(buffer)
    }
}

impl<R: Read> Read for HashRead<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.digest.update(&buffer[..count]);
        self.count += count as u64;
        Ok(count)
    }
}
