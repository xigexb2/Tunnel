//! 管理当前日志文件及按日期或大小触发的轮转

use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::time::{Duration, Instant};

use time::{Date, OffsetDateTime};

use crate::paths::{ArchiveId, ArchiveKind, LogPaths, open_regular, private_file};

const MAX_BYTES: u64 = 100 * 1024 * 1024;
const ROTATION_RETRY: Duration = Duration::from_secs(5);

/// 当前写入文件及下一归档文件序号的轮转状态
pub(crate) struct Active {
    file: Option<ActiveFile>,
    sequence: u64,
    retry_at: Option<Instant>,
}

impl Active {
    /// 打开或创建当前日志文件，并从已有归档推导轮转状态
    pub(crate) fn open(paths: &LogPaths) -> io::Result<Self> {
        let file = ActiveFile::open(paths, today())?;
        let mut sequence = 0;
        for entry in fs::read_dir(paths.directory())? {
            let entry = entry?;
            if let Some((id, _)) = paths.parse(&entry.file_name()) {
                sequence = sequence.max(id.sequence);
            }
        }
        Ok(Self {
            file: Some(file),
            sequence,
            retry_at: None,
        })
    }

    /// 返回可写的活动文件，轮转移走旧文件后按需重开
    pub(crate) fn file(&mut self, paths: &LogPaths, now: Date) -> io::Result<&mut ActiveFile> {
        match &mut self.file {
            Some(_) => {}
            None => self.file = Some(ActiveFile::open(paths, now)?),
        }
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("活动日志尚未打开"))
    }

    /// 按 UTC 日期、写入大小及重试期限判断是否将活动文件移入待归档位置
    pub(crate) fn rotate_due(
        &mut self,
        paths: &LogPaths,
        now: Date,
        incoming_bytes: usize,
    ) -> io::Result<bool> {
        let Some(file) = &self.file else {
            return Ok(false);
        };
        if file.len == 0
            || (file.date == now
                && file.len < MAX_BYTES
                && file.len.saturating_add(incoming_bytes as u64) <= MAX_BYTES)
            || self
                .retry_at
                .is_some_and(|retry_at| Instant::now() < retry_at)
        {
            return Ok(false);
        }
        match self.rotate(paths, file.date) {
            Ok(()) => {
                self.retry_at = None;
                Ok(true)
            }
            Err(error) => {
                self.retry_at = Some(Instant::now() + ROTATION_RETRY);
                Err(error)
            }
        }
    }

    fn rotate(&mut self, paths: &LogPaths, date: Date) -> io::Result<()> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("日志归档序号已耗尽"))?;
        let id = ArchiveId { date, sequence };
        let pending = paths.archive(id, ArchiveKind::Pending);
        match fs::symlink_metadata(&pending) {
            Ok(_) => {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    pending.display().to_string(),
                ));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // 在文件仍打开时改名，失败时保留写入句柄并继续记录。
        fs::rename(paths.active(), pending)?;
        self.sequence = sequence;
        self.file = None;
        Ok(())
    }
}

/// 持有当前日志句柄、已写入字节数和日期
pub(crate) struct ActiveFile {
    file: File,
    date: Date,
    len: u64,
}

impl ActiveFile {
    fn open(paths: &LogPaths, now: Date) -> io::Result<Self> {
        let file = open_regular(paths.active(), private_file().append(true).create(true))?;
        let metadata = file.metadata()?;
        let len = metadata.len();
        let date = if len == 0 {
            now
        } else {
            OffsetDateTime::from(metadata.modified()?).date()
        };
        Ok(Self { file, date, len })
    }

    /// 写入日志片段并记录实际已写入的字节数
    pub(crate) fn write(&mut self, buffer: &[u8], now: Date) -> io::Result<usize> {
        let written = self.file.write(buffer)?;
        if self.len == 0 && written > 0 {
            self.date = now;
        }
        self.len = self.len.saturating_add(written as u64);
        Ok(written)
    }

    /// 循环写入完整日志记录，空写入会报告错误
    pub(crate) fn write_all(&mut self, mut buffer: &[u8], now: Date) -> io::Result<()> {
        while !buffer.is_empty() {
            match self.write(buffer, now) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(written) => buffer = &buffer[written..],
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// 刷新当前普通文件的写入接口，不要求同步磁盘
    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// 取得日志轮转使用的 UTC 日期
pub(crate) fn today() -> Date {
    OffsetDateTime::now_utc().date()
}
