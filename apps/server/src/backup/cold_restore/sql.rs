//! 核对原生备份中的结构登记，导入前保留结构和数据并暂缓数据库就绪。

use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
};
use tunnel_storage::{Backend, maintenance::cold_restore_signature};

const MARKER_SCAN_BYTES: u64 = 4096;
const PG_MARKER: &[u8] = b"COPY public.tunnel_schema (id, signature, ready) FROM stdin;";

/// 归档中必须有一个本版的就绪登记。原生导入在复核和封存前不发布该登记。
pub(super) fn prepare(source: &Path, destination: &Path, backend: Backend) -> Result<()> {
    tunnel_pki::write_new(destination, &[]).context("创建冷恢复导入 SQL")?;
    let mut writer = BufWriter::new(File::options().write(true).open(destination)?);
    scan(source, backend, &mut writer)?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(())
}

/// 覆盖恢复与回滚保留原始 SQL，仅核对唯一的当前版本就绪登记。
pub(in crate::backup) fn validate(source: &Path, backend: Backend) -> Result<()> {
    scan(source, backend, &mut std::io::sink())
}

fn scan(source: &Path, backend: Backend, writer: &mut impl Write) -> Result<()> {
    ensure!(
        std::fs::symlink_metadata(source)?.is_file(),
        "备份 SQL 不是普通文件"
    );
    let mut reader = BufReader::new(File::open(source)?);
    let signature = cold_restore_signature();
    let expected = match backend {
        Backend::Sqlite => format!("INSERT INTO tunnel_schema VALUES(1,'{signature}',1);"),
        Backend::Mysql => format!("INSERT INTO `tunnel_schema` VALUES (1,'{signature}',1);"),
        Backend::Postgres => format!("1\t{signature}\t1"),
    };
    let mut found = false;
    let mut start = true;
    let mut line = Vec::with_capacity(MARKER_SCAN_BYTES as usize);
    while read_part(&mut reader, &mut line)? {
        if start && is_marker(trim_line(&line), backend) {
            ensure!(!found, "备份含多个数据库格式登记");
            verify_marker(&mut reader, &mut line, expected.as_bytes(), backend)?;
            found = true;
            continue;
        }
        start = line.ends_with(b"\n");
        writer.write_all(&line)?;
    }
    ensure!(found, "备份缺少本版数据库格式登记");
    Ok(())
}

fn read_part(reader: &mut impl BufRead, part: &mut Vec<u8>) -> Result<bool> {
    // 单行可能含大量十六进制数据，按片段处理并只识别行首。
    part.clear();
    Ok(reader.take(MARKER_SCAN_BYTES).read_until(b'\n', part)? > 0)
}

fn is_marker(line: &[u8], backend: Backend) -> bool {
    match backend {
        Backend::Sqlite => line.starts_with(b"INSERT INTO tunnel_schema VALUES"),
        Backend::Mysql => line.starts_with(b"INSERT INTO `tunnel_schema` VALUES"),
        Backend::Postgres => line.starts_with(b"COPY public.tunnel_schema "),
    }
}

fn verify_marker(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    expected: &[u8],
    backend: Backend,
) -> Result<()> {
    if matches!(backend, Backend::Postgres) {
        ensure!(
            trim_line(line) == PG_MARKER && read_part(reader, line)?,
            "备份格式登记缺少数据"
        );
    }
    ensure!(
        trim_line(line) == expected,
        "备份数据库结构与当前版本不匹配"
    );
    if matches!(backend, Backend::Postgres) {
        ensure!(
            read_part(reader, line)? && trim_line(line) == b"\\.",
            "备份格式登记应只含一条记录"
        );
    }
    Ok(())
}

fn trim_line(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}
