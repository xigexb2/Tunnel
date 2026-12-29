//! 串行归档已封存的日志文件，并维护退出排空与过期清理

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;

use crate::Shared;
use crate::active::today;
use crate::paths::{ArchiveId, ArchiveKind, LogPaths, open_regular, private_file};

const RETAIN: usize = 30;
const BUFFER_BYTES: usize = 64 * 1024;
const TICK: Duration = Duration::from_secs(5);
const ARCHIVE_RETRY: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// 共享归档终止及排空信号
#[derive(Default)]
pub(crate) struct Control {
    abandon: AtomicBool,
    deadline: OnceLock<Instant>,
}

impl Control {
    /// 报告当前归档线程是否已进入排空阶段
    pub(crate) fn draining(&self) -> bool {
        self.deadline.get().is_some()
    }

    fn check(&self) -> io::Result<()> {
        if self.abandon.load(Ordering::Relaxed) {
            return Err(ErrorKind::Interrupted.into());
        }
        if self
            .deadline
            .get()
            .is_some_and(|deadline| Instant::now() >= *deadline)
        {
            return Err(io::Error::new(ErrorKind::TimedOut, "等待日志归档超时"));
        }
        Ok(())
    }
}

/// 持有日志归档线程的等待句柄
pub(crate) struct Worker {
    thread: Mutex<Option<JoinHandle<io::Result<()>>>>,
}

impl Worker {
    /// 启动与当前日志写入器配对的独立归档线程
    pub(crate) fn spawn(shared: Arc<Shared>, signals: Receiver<()>) -> io::Result<Self> {
        let thread = thread::Builder::new()
            .name("tunnel-log-archive".into())
            .spawn(move || run(&shared, &signals))?;
        Ok(Self {
            thread: Mutex::new(Some(thread)),
        })
    }

    /// 发出排空信号并等待归档线程完成关闭
    pub(crate) fn shutdown(&self, shared: &Shared) -> io::Result<()> {
        // 与正常写入串行，确保停止信号发出后不再产生新的待归档文件。
        let active = shared.lock()?;
        shared
            .control
            .deadline
            .get_or_init(|| Instant::now() + SHUTDOWN_TIMEOUT);
        drop(active);
        shared.notify_worker();
        self.join()
    }

    /// 通知归档线程放弃排空并等待退出
    pub(crate) fn cancel(&self, shared: &Shared) {
        shared.control.abandon.store(true, Ordering::Relaxed);
        shared.notify_worker();
        let _ = self.join();
    }

    fn join(&self) -> io::Result<()> {
        let mut thread = self
            .thread
            .lock()
            .map_err(|_| io::Error::other("日志归档线程状态锁已损坏"))?;
        match thread.take() {
            Some(worker) => worker
                .join()
                .map_err(|_| io::Error::other("日志归档线程异常退出"))?,
            None => Ok(()),
        }
    }
}

fn run(shared: &Shared, signals: &Receiver<()>) -> io::Result<()> {
    let mut pending = true;
    let mut last_scan = Instant::now();
    let mut retry_at = None;
    loop {
        shared.control.check()?;
        {
            let mut active = shared.lock()?;
            if !shared.control.draining() {
                shared.rotate(&mut active, today(), 0);
            }
        }
        if shared.control.draining() {
            return reconcile(&shared.paths, &shared.control);
        }
        // 空闲期间也定时核对归档上限，不依赖下一次业务写入或进程重启。
        pending |= last_scan.elapsed() >= Duration::from_secs(3600);
        if pending && retry_at.is_none_or(|deadline| Instant::now() >= deadline) {
            match reconcile(&shared.paths, &shared.control) {
                Ok(()) => {
                    last_scan = Instant::now();
                    pending = false;
                    retry_at = None;
                }
                Err(error) => {
                    shared.control.check()?;
                    shared.report("归档日志", &error);
                    retry_at = Some(Instant::now() + ARCHIVE_RETRY);
                }
            }
        }
        match signals.recv_timeout(TICK) {
            Ok(()) => pending = true,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

fn reconcile(paths: &LogPaths, control: &Control) -> io::Result<()> {
    let mut result = Ok(());
    for entry in fs::read_dir(paths.directory())? {
        control.check()?;
        let entry = entry?;
        let Some((id, kind)) = paths.parse(&entry.file_name()) else {
            continue;
        };
        let attempt = match kind {
            ArchiveKind::Pending if entry.file_type()?.is_file() => archive(paths, id, control),
            ArchiveKind::Temporary if !exists(&paths.archive(id, ArchiveKind::Pending))? => {
                if exists(&paths.archive(id, ArchiveKind::Gzip))? {
                    remove_if_present(&entry.path())
                } else {
                    Ok(())
                }
            }
            _ => continue,
        };
        if let Err(error) = attempt
            && result.is_ok()
        {
            result = Err(io::Error::new(
                error.kind(),
                format!("{}：{error}", entry.path().display()),
            ));
        }
    }
    result.and(prune(paths, control))
}

fn archive(paths: &LogPaths, id: ArchiveId, control: &Control) -> io::Result<()> {
    let pending = paths.archive(id, ArchiveKind::Pending);
    let gzip = paths.archive(id, ArchiveKind::Gzip);
    let temporary = paths.archive(id, ArchiveKind::Temporary);
    if exists(&gzip)? {
        // 上次可能在发布压缩包后退出。仅当数据完全一致时删除原文。
        verify_archive(&pending, &gzip, control)?;
    } else {
        remove_if_present(&temporary)?;
        let result = compress(&pending, &temporary, control)
            .and_then(|()| control.check())
            .and_then(|()| fs::rename(&temporary, &gzip));
        if result.is_err() {
            let _ = remove_if_present(&temporary);
        }
        result?;
    }
    // 压缩包已完整写入，目录中的新名字持久化后才移除原文。
    sync_directory(paths.directory())?;
    remove_if_present(&pending)?;
    remove_if_present(&temporary)
}

fn compress(pending: &Path, temporary: &Path, control: &Control) -> io::Result<()> {
    let mut data = open_regular(pending, OpenOptions::new().read(true))?;
    let output = private_file()
        .write(true)
        .create_new(true)
        .open(temporary)?;
    let mut encoder = GzEncoder::new(output, Compression::fast());
    let mut buffer = [0_u8; BUFFER_BYTES];
    loop {
        control.check()?;
        let bytes_read = read(&mut data, &mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        encoder.write_all(&buffer[..bytes_read])?;
    }
    encoder.finish()?.sync_all()
}

fn verify_archive(pending: &Path, gzip: &Path, control: &Control) -> io::Result<()> {
    let read_options = OpenOptions::new().read(true).clone();
    let mut data = open_regular(pending, &read_options)?;
    let mut decoded = MultiGzDecoder::new(open_regular(gzip, &read_options)?);
    let mut data_buffer = [0_u8; BUFFER_BYTES];
    let mut decoded_buffer = [0_u8; BUFFER_BYTES];
    loop {
        control.check()?;
        let bytes_read = read(&mut data, &mut data_buffer)?;
        if bytes_read == 0 {
            return if read(&mut decoded, &mut decoded_buffer[..1])? == 0 {
                Ok(())
            } else {
                Err(archive_mismatch())
            };
        }
        decoded.read_exact(&mut decoded_buffer[..bytes_read])?;
        if data_buffer[..bytes_read] != decoded_buffer[..bytes_read] {
            return Err(archive_mismatch());
        }
    }
}

fn archive_mismatch() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "gzip 归档和待处理原文不一致")
}

fn prune(paths: &LogPaths, control: &Control) -> io::Result<()> {
    let mut newest = BinaryHeap::with_capacity(RETAIN + 1);
    let mut result = Ok(());
    for entry in fs::read_dir(paths.directory())? {
        control.check()?;
        let entry = entry?;
        let Some((id, ArchiveKind::Gzip)) = paths.parse(&entry.file_name()) else {
            continue;
        };
        if !entry.file_type()?.is_file() {
            continue;
        }
        // 同序号仍有原文时，压缩包尚未完成校验或发布收尾。
        if exists(&paths.archive(id, ArchiveKind::Pending))? {
            continue;
        }
        newest.push(Reverse(id));
        if newest.len() <= RETAIN {
            continue;
        }
        if let Some(Reverse(expired)) = newest.pop() {
            let removal = remove_if_present(&paths.archive(expired, ArchiveKind::Gzip));
            result = result.and(removal);
        }
    }
    result
}

fn read(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    fs::File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_: &Path) -> io::Result<()> {
    Ok(())
}
