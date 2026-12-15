//! 在已打开的发布目录内查找文件与生成目录索引

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use std::{fs, time::SystemTime};

const MAX_PATH: usize = 4096;
pub(super) const MAX_DEPTH: usize = 32;
const MAX_LISTED_ENTRIES: usize = 1024;

pub(super) struct RequestPath {
    pub(super) parts: Vec<String>,
    pub(super) trailing_slash: bool,
}

impl RequestPath {
    pub(super) fn parse(path: &str, prefix: &[String]) -> Option<Self> {
        if path.len() > MAX_PATH || path.starts_with("//") {
            return None;
        }
        let relative = path.strip_prefix('/')?;
        let relative = relative.strip_suffix('/').unwrap_or(relative);
        let mut parts = Vec::new();
        if !relative.is_empty() {
            for raw in relative.split('/') {
                let part = percent_decode_str(raw).decode_utf8().ok()?;
                if !valid_component(&part) || parts.len() == MAX_DEPTH {
                    return None;
                }
                parts.push(part.into_owned());
            }
        }
        if !parts.starts_with(prefix) {
            return None;
        }
        parts.drain(..prefix.len());
        Some(Self {
            parts,
            trailing_slash: path.ends_with('/'),
        })
    }
}

pub(super) fn valid_component(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 255
        && !part.starts_with('.')
        && !part.ends_with(['.', ' '])
        && !part.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '%'
                )
        })
}

pub(super) enum Asset {
    File(PublishedFile),
    Listing(Vec<u8>),
    Redirect { append_slash: bool },
    ListingTooLarge,
}

pub(super) struct PublishedFile {
    pub(super) file: fs::File,
    pub(super) size: u64,
    pub(super) mime: mime_guess::Mime,
    pub(super) modified: Option<SystemTime>,
}

pub(super) fn find(directory: &Dir, path: &RequestPath, listing: bool) -> Option<Asset> {
    let Some((name, parents)) = path.parts.split_last() else {
        return directory_asset(directory, path, listing);
    };
    let mut directory = directory.try_clone().ok()?;
    for part in parents {
        directory = open_dir(&directory, part)?;
    }
    if let Some(file) = open_file(&directory, name) {
        if path.trailing_slash || name == "index.html" {
            return Some(Asset::Redirect {
                append_slash: false,
            });
        }
        return Some(Asset::File(file));
    }
    directory_asset(&open_dir(&directory, name)?, path, listing)
}

fn directory_asset(directory: &Dir, path: &RequestPath, listing: bool) -> Option<Asset> {
    if !path.trailing_slash {
        return Some(Asset::Redirect { append_slash: true });
    }
    if let Some(file) = open_file(directory, "index.html") {
        return Some(Asset::File(file));
    }
    if !listing {
        return None;
    }
    list(directory)
}

fn open_dir(directory: &Dir, name: &str) -> Option<Dir> {
    // 用目录句柄逐段查找，禁止解析目录链接
    let child = directory.open_dir_nofollow(name).ok()?;
    #[cfg(windows)]
    if is_reparse_point(&child.dir_metadata().ok()?) {
        return None;
    }
    Some(child)
}

fn open_file(directory: &Dir, name: &str) -> Option<PublishedFile> {
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        // 避免打开特殊文件时阻塞在文件类型检查之前
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = directory.open_with(name, &options).ok()?;
    let metadata = file.metadata().ok()?;
    #[cfg(windows)]
    if is_reparse_point(&metadata) {
        return None;
    }
    if !metadata.is_file() {
        return None;
    }
    Some(PublishedFile {
        file: file.into_std(),
        size: metadata.len(),
        mime: mime_guess::from_path(name).first_or_octet_stream(),
        modified: metadata.modified().ok().map(|time| time.into_std()),
    })
}

fn list(directory: &Dir) -> Option<Asset> {
    let mut entries = Vec::new();
    for (index, entry) in directory.entries().ok()?.enumerate() {
        if index == MAX_LISTED_ENTRIES {
            return Some(Asset::ListingTooLarge);
        }
        let entry = entry.ok()?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !valid_component(&name) {
            continue;
        }
        let kind = entry.file_type().ok()?;
        if !kind.is_file() && !kind.is_dir() {
            continue;
        }
        #[cfg(windows)]
        if is_reparse_point(&entry.metadata().ok()?) {
            continue;
        }
        entries.push((name, kind.is_dir()));
    }
    entries.sort_unstable();
    let mut html = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>目录索引</title></head><body><h1>目录索引</h1><ul>",
    );
    for (name, is_dir) in entries {
        html.push_str("<li><a href=\"");
        html.extend(utf8_percent_encode(&name, NON_ALPHANUMERIC));
        if is_dir {
            html.push('/');
        }
        html.push_str("\">");
        // 文件名用于可点击文本，独立于链接地址的百分号编码
        for ch in name.chars() {
            match ch {
                '&' => html.push_str("&amp;"),
                '<' => html.push_str("&lt;"),
                '>' => html.push_str("&gt;"),
                '"' => html.push_str("&quot;"),
                '\'' => html.push_str("&#39;"),
                _ => html.push(ch),
            }
        }
        if is_dir {
            html.push('/');
        }
        html.push_str("</a></li>");
    }
    html.push_str("</ul></body></html>");
    Some(Asset::Listing(html.into_bytes()))
}

#[cfg(windows)]
fn is_reparse_point(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}
