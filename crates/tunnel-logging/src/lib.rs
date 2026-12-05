//! 客户端与服务端共享的日志轮换和归档。

mod active;
mod archive;
mod output;
mod paths;
pub mod runtime;
mod subscriber;

pub use subscriber::{LogArgs, ProcessLog};

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};

use time::Date;
use tracing_subscriber::fmt::MakeWriter;

use active::{Active, today};
use archive::{Control, Worker};
use paths::LogPaths;

/// 按 UTC 日期和 100 MiB 阈值轮换的日志写入器。
///
/// 独占同目录的日志锁，后台压缩归档，保留最近 30 个 gzip 文件。
#[derive(Clone)]
pub struct RollingFile {
    inner: Arc<Inner>,
}

impl RollingFile {
    /// 打开并独占活动日志。日志目录不存在时会创建。
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let paths = LogPaths::new(path.as_ref())?;
        let lock = paths.claim()?;
        let mut active = Active::open(&paths)?;
        // 短命令可能没有文件日志事件，启动时也必须切换到当前活动文件。
        let date = today();
        let rotation = active.rotate_due(&paths, date, 0);
        active.file(&paths, date)?;
        let (wake, signals) = sync_channel(1);
        let shared = Arc::new(Shared {
            paths,
            active: Mutex::new(active),
            wake,
            control: Control::default(),
        });
        if let Err(error) = rotation {
            shared.report("轮换活动日志", &error);
        }
        let worker = Worker::spawn(Arc::clone(&shared), signals)?;
        Ok(Self {
            inner: Arc::new(Inner {
                worker,
                shared,
                _lock: lock,
            }),
        })
    }

    /// 在应用停止产生日志后，等待后台处理已轮换的文件。
    ///
    /// 达到退出等待上限或归档出错时，待处理的原文保留给下次启动重试。
    pub fn shutdown(&self) -> io::Result<()> {
        self.inner.worker.shutdown(&self.inner.shared)
    }
}

struct Inner {
    worker: Worker,
    shared: Arc<Shared>,
    _lock: File,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.worker.cancel(&self.shared);
    }
}

struct Shared {
    paths: LogPaths,
    active: Mutex<Active>,
    wake: SyncSender<()>,
    control: Control,
}

impl Shared {
    fn lock(&self) -> io::Result<MutexGuard<'_, Active>> {
        self.active
            .lock()
            .map_err(|_| io::Error::other("活动日志状态锁已损坏"))
    }

    fn rotate(&self, active: &mut Active, date: Date, incoming_bytes: usize) {
        match active.rotate_due(&self.paths, date, incoming_bytes) {
            Ok(true) => {
                self.notify_worker();
                if let Err(error) = active.file(&self.paths, date) {
                    self.report("重新打开活动日志", &error);
                }
            }
            Ok(false) => {}
            Err(error) => self.report("轮换活动日志", &error),
        }
    }

    fn writer_operation<T>(
        &self,
        incoming_bytes: usize,
        operation: impl FnOnce(&mut active::ActiveFile, Date) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut active = self.lock()?;
        let date = today();
        let rotation_allowed = !self.control.draining();
        if rotation_allowed {
            self.rotate(&mut active, date, incoming_bytes);
        }
        let result = operation(active.file(&self.paths, date)?, date);
        if rotation_allowed {
            self.rotate(&mut active, date, 0);
        }
        result
    }

    fn notify_worker(&self) {
        // 归档任务记录在磁盘上。队列满时已有唤醒信号，无需重复排队。
        let _ = self.wake.try_send(());
    }

    fn report(&self, operation: &str, error: &io::Error) {
        // 直接写标准错误，避免日志故障再次调用同一个写入器。
        let _ = writeln!(
            io::stderr().lock(),
            "日志文件 {}：{operation}失败：{error}",
            self.paths.active().display()
        );
    }
}

/// 格式化记录的写入句柄。
pub struct LogWriter<'a> {
    shared: &'a Shared,
}

impl Write for LogWriter<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.shared
            .writer_operation(buffer.len(), |file, date| file.write(buffer, date))
    }

    fn write_all(&mut self, buffer: &[u8]) -> io::Result<()> {
        if buffer.is_empty() {
            return Ok(());
        }
        // 持锁写完整条格式化记录，避免部分写入跨文件。
        self.shared
            .writer_operation(buffer.len(), |file, date| file.write_all(buffer, date))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.shared
            .lock()?
            .file(&self.shared.paths, today())?
            .flush()
    }
}

impl<'a> MakeWriter<'a> for RollingFile {
    type Writer = LogWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter {
            shared: &self.inner.shared,
        }
    }
}
