//! 固定目录句柄逐段打开挑战文件，禁止跟随目录或文件链接。

use anyhow::{Context, Result, ensure};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, Metadata, OpenOptions},
};
use std::{io::Read, path::Path};

const MAX_TOKEN: usize = 255;
// RFC 8555 的账户密钥指纹为无填充的 SHA-256 Base64URL 编码。
const THUMBPRINT_LEN: usize = 43;

pub(super) fn open(path: &Path) -> Result<Dir> {
    let parent = path.parent().context("校验目录缺少父目录")?;
    let name = path.file_name().context("校验目录缺少名称")?;
    let parent = Dir::open_ambient_dir(
        if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        },
        ambient_authority(),
    )?;
    child(&parent, name.as_ref())
}

fn child(parent: &Dir, path: &Path) -> Result<Dir> {
    let dir = parent.open_dir_nofollow(path)?;
    ensure!(!is_link(&dir.dir_metadata()?), "校验目录不允许链接");
    Ok(dir)
}

fn is_link(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

pub(super) fn valid_token(token: &str) -> bool {
    (1..=MAX_TOKEN).contains(&token.len()) && base64url(token.as_bytes())
}

fn base64url(input: &[u8]) -> bool {
    input
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(super) fn read(root: &Dir, token: &str) -> Option<Vec<u8>> {
    let well_known = child(root, Path::new(".well-known")).ok()?;
    let challenges = child(&well_known, Path::new("acme-challenge")).ok()?;
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        // 文件类型必须由打开后的句柄确认，禁止特殊文件在打开阶段挂起。
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = challenges.open_with(token, &options).ok()?;
    let metadata = file.metadata().ok()?;
    let length = token.len() + 1 + THUMBPRINT_LEN;
    if !metadata.is_file() || is_link(&metadata) || metadata.len() != length as u64 {
        return None;
    }
    let mut bytes = Vec::with_capacity(length + 1);
    file.take(length as u64 + 1).read_to_end(&mut bytes).ok()?;
    let fingerprint = bytes.strip_prefix(token.as_bytes())?.strip_prefix(b".")?;
    (fingerprint.len() == THUMBPRINT_LEN && base64url(fingerprint)).then_some(bytes)
}
