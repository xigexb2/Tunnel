use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use time::{Date, Month};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ArchiveId {
    pub(crate) sequence: u64,
    pub(crate) date: Date,
}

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

pub(crate) struct LogPaths {
    directory: PathBuf,
    active: PathBuf,
    prefix: OsString,
}

impl LogPaths {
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

    pub(crate) fn active(&self) -> &Path {
        &self.active
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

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

    pub(crate) fn archive(&self, id: ArchiveId, kind: ArchiveKind) -> PathBuf {
        self.with_suffix(&format!(
            "{}.{:020}.{}",
            id.date,
            id.sequence,
            kind.suffix()
        ))
    }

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

pub(crate) fn open_regular(path: &Path, options: &OpenOptions) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => return Err(non_regular(path)),
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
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
