//! 在原订阅器内把日志输出切换到终端或重新打开的文件。

use crate::RollingFile;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock, RwLockReadGuard},
};
use tracing::{Level, Metadata};
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone)]
pub(crate) struct FileOutput(Arc<State>);

struct State {
    path: PathBuf,
    transition: Mutex<()>,
    writer: RwLock<Option<RollingFile>>,
}

impl FileOutput {
    pub(crate) fn open(path: PathBuf, paused: bool) -> io::Result<Self> {
        let writer = (!paused).then(|| open_writer(&path)).transpose()?;
        Ok(Self(Arc::new(State {
            path,
            transition: Mutex::new(()),
            writer: RwLock::new(writer),
        })))
    }

    pub(crate) fn suspend(&self) -> io::Result<()> {
        let _transition = self.0.transition.lock().map_err(poisoned)?;
        // 先等待正在写入的记录结束，再将新记录切换到终端。
        let writer = self.0.writer.write().map_err(poisoned)?.take();
        // 不持有写入锁等待归档线程，期间终端仍可实时输出。
        writer.map_or(Ok(()), |writer| writer.shutdown())
    }

    pub(crate) fn resume(&self) -> io::Result<()> {
        let _transition = self.0.transition.lock().map_err(poisoned)?;
        if self.0.writer.read().map_err(poisoned)?.is_none() {
            let writer = open_writer(&self.0.path)?;
            *self.0.writer.write().map_err(poisoned)? = Some(writer);
        }
        Ok(())
    }

    fn writer(&self, fallback: bool) -> Writer<'_> {
        Writer {
            file: self.0.writer.read().ok(),
            fallback,
        }
    }
}

fn open_writer(path: &Path) -> io::Result<RollingFile> {
    RollingFile::open(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("打开日志 {} 失败：{error}", path.display()),
        )
    })
}

fn poisoned<T>(_: std::sync::PoisonError<T>) -> io::Error {
    io::Error::other("日志输出状态锁已损坏")
}

impl<'a> MakeWriter<'a> for FileOutput {
    type Writer = Writer<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        self.writer(true)
    }

    fn make_writer_for(&'a self, metadata: &Metadata<'_>) -> Self::Writer {
        // 终端订阅层始终处理错误，暂停期间不重复输出它们。
        self.writer(*metadata.level() != Level::ERROR)
    }
}

pub(crate) struct Writer<'a> {
    file: Option<RwLockReadGuard<'a, Option<RollingFile>>>,
    fallback: bool,
}

impl Writer<'_> {
    fn output<T>(&self, operation: impl FnOnce(&mut dyn Write) -> io::Result<T>) -> io::Result<T> {
        if let Some(file) = self.file.as_deref().and_then(Option::as_ref) {
            operation(&mut file.make_writer())
        } else if self.fallback {
            operation(&mut io::stdout().lock())
        } else {
            operation(&mut io::sink())
        }
    }
}

impl Write for Writer<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.output(|writer| writer.write(buffer))
    }

    fn write_all(&mut self, buffer: &[u8]) -> io::Result<()> {
        self.output(|writer| writer.write_all(buffer))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output(|writer| writer.flush())
    }
}
