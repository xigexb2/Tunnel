//! 约束活动日志与归档的命名、写入权限及进程互斥

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use time::{Date, Month};

/// 由 UTC 日期与单调递增的序号标识一个日志归档
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ArchiveId {
    pub(crate) sequence: u64,
    pub(crate) date: Date,
}

/// 日志文件在待归档、压缩暂存和已完成阶段的后缀类型
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchiveKind {
    Pending,
    Gzip,
    Temporary,
}

impl ArchiveKind {
    fn suffix(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Gzip => "gz",
            Self::Temporary => "gz.tmp",
        }
    }
}

/// 从活动日志路径派生受控的归档和锁文件路径
pub(crate) struct LogPaths {
    directory: PathBuf,
    active: PathBuf,
    prefix: OsString,
}

impl LogPaths {
    /// 验证日志文件名并建立同目录归档命名空间
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "日志路径必须指定文件名"))?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let directory = fs::canonicalize(parent)?;
        let active = directory.join(name);
        let mut prefix = name.to_os_string();
        prefix.push(".");
        Ok(Self {
            directory,
            active,
            prefix,
        })
    }

    /// 返回活动日志文件路径
    pub(crate) fn active(&self) -> &Path {
        &self.active
    }

    /// 返回活动日志所在的归档目录
    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    /// 持有日志文件的进程级独占锁，句柄释放时解除
    pub(crate) fn claim(&self) -> io::Result<File> {
        let path = self.with_suffix("lock");
        let file = open_regular(&path, private_file().read(true).write(true).create(true))?;
        file.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => io::Error::new(
                ErrorKind::WouldBlock,
                format!("日志文件 {} 已有写入进程", self.active.display()),
            ),
            TryLockError::Error(error) => error,
        })?;
        Ok(file)
    }

    /// 按归档标识和归档阶段生成完整本地路径
    pub(crate) fn archive(&self, id: ArchiveId, kind: ArchiveKind) -> PathBuf {
        self.with_suffix(&format!(
            "{}.{:020}.{}",
            id.date,
            id.sequence,
            kind.suffix()
        ))
    }

    /// 仅解析当前活动日志命名空间内符合格式的归档名
    pub(crate) fn parse(&self, name: &OsStr) -> Option<(ArchiveId, ArchiveKind)> {
        let (prefix, suffix) = name
            .as_encoded_bytes()
            .split_at_checked(self.prefix.as_encoded_bytes().len())?;
        if !matches_prefix(prefix, self.prefix.as_encoded_bytes()) {
            return None;
        }
        let suffix = std::str::from_utf8(suffix).ok()?;
        let (date, suffix) = suffix.split_once('.')?;
        let (sequence, kind) = suffix.split_once('.')?;
        if !is_digits(date.get(..4)?, 4) || !is_digits(sequence, 20) {
            return None;
        }
        let (year, rest) = date.split_once('-')?;
        let (month, day) = rest.split_once('-')?;
        if year.len() != 4 || !is_digits(month, 2) || !is_digits(day, 2) {
            return None;
        }
        let month = Month::try_from(month.parse::<u8>().ok()?).ok()?;
        let date = Date::from_calendar_date(year.parse().ok()?, month, day.parse().ok()?).ok()?;
        let id = ArchiveId {
            sequence: sequence.parse().ok()?,
            date,
        };
        let kind = match kind {
            "pending" => ArchiveKind::Pending,
            "gz" => ArchiveKind::Gzip,
            "gz.tmp" => ArchiveKind::Temporary,
            _ => return None,
        };
        Some((id, kind))
    }

    fn with_suffix(&self, suffix: &str) -> PathBuf {
        let mut name = self.prefix.clone();
        name.push(suffix);
        self.directory.join(name)
    }
}

fn matches_prefix(actual: &[u8], expected: &[u8]) -> bool {
    if cfg!(windows) {
        actual.eq_ignore_ascii_case(expected)
    } else {
        actual == expected
    }
}

fn is_digits(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// 配置仅日志拥有者可访问的文件打开方式
pub(crate) fn private_file() -> OpenOptions {
    let options = OpenOptions::new();
    #[cfg(unix)]
    let options = {
        use std::os::unix::fs::OpenOptionsExt;

        let mut options = options;
        options.mode(0o600);
        options
    };
    options
}

/// 拒绝特殊文件与符号链接，并打开已验证的普通日志文件
pub(crate) fn open_regular(path: &Path, options: &OpenOptions) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => return Err(non_regular(path)),
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    #[cfg(unix)]
    let options = {
        use std::os::unix::fs::OpenOptionsExt;
        // 在内核打开文件时再次约束末级链接和特殊文件，避免检查与打开之间的路径替换。
        let mut options = options.clone();
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options
    };
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(non_regular(path));
    }
    Ok(file)
}

fn non_regular(path: &Path) -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        format!("日志路径 {} 必须是普通文件", path.display()),
    )
}
