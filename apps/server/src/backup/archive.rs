//! 流式备份格式，由 SQL、数据目录、日志目录和完整性清单组成。

mod restore;
mod source;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

pub(super) use restore::extract;
pub(super) use source::create;

const DATABASE: &str = "database.sql";
const DATA: &str = "data";
const LOGS: &str = "logs";
const MANIFEST: &str = "manifest.json";
const FORMAT_VERSION: u32 = 1;
const MAX_PATH: usize = 4096;
const MAX_DEPTH: usize = 64;
const MAX_MANIFEST: u64 = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    engine: String,
    sha256: String,
}

fn validate_path(path: &str) -> Result<()> {
    ensure!(path.len() <= MAX_PATH, "备份成员路径过长");
    for (index, part) in path.split('/').enumerate() {
        ensure!(index <= MAX_DEPTH, "备份成员目录层级过深");
        validate_component(part)?;
    }
    Ok(())
}

fn validate_component(part: &str) -> Result<()> {
    ensure!(
        !part.is_empty()
            && part.len() <= 255
            && !matches!(part, "." | "..")
            && !part.ends_with(['.', ' '])
            && !part.chars().any(|ch| {
                ch.is_control()
                    || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            })
            && !is_reserved_name(part),
        "备份成员路径包含无效名称"
    );
    Ok(())
}

fn is_reserved_name(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let stem = stem.to_ascii_uppercase();
    stem.strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(suffix, "¹" | "²" | "³") || matches!(suffix.as_bytes(), [b'1'..=b'9'])
        })
}

fn begin_member(
    digest: &mut Sha256,
    path: &str,
    directory: bool,
    size: u64,
    mode: u32,
    mtime: u64,
) {
    // 固定宽度记录边界，避免文件名和正文拼接出现歧义。
    digest.update([u8::from(directory)]);
    digest.update((path.len() as u64).to_be_bytes());
    digest.update(path.as_bytes());
    digest.update(size.to_be_bytes());
    digest.update(mode.to_be_bytes());
    digest.update(mtime.to_be_bytes());
}

struct HashRead<'a, R> {
    inner: R,
    digest: &'a mut Sha256,
    count: u64,
}

impl<'a, R> HashRead<'a, R> {
    fn new(inner: R, digest: &'a mut Sha256) -> Self {
        Self {
            inner,
            digest,
            count: 0,
        }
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
