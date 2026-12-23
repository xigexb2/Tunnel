//! Append-mode files shared by the debug and audit logs.
//!
//! A [`SharedFile`] is opened by path; the logs of this process that open
//! the same path share it (one descriptor, one mutex), and it is closed when
//! the last of them drops its handle. Writes take an exclusive `fcntl` lock
//! too, so that several processes can share one file (`flock(2)`
//! would not do: its locks are shared by the processes that inherited the
//! descriptor, e.g. nginx workers; and `fcntl` locks do not exclude the
//! threads of one process, hence the shared mutex).
//!
//! A file follows its path: when the path names another file than the open
//! one (the log was renamed or removed by a rotation), a write opens the
//! path again first, so no signal or reload is needed to rotate a log.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

use crate::utils::system::io_reason;
#[cfg(unix)]
use rustix::fs::{FlockOperation, fcntl_lock};
#[cfg(unix)]
use rustix::io::retry_on_intr;

/// A file open for appending, shared by the handles to it.
#[derive(Debug)]
pub struct SharedFile {
    name: String,
    file: Mutex<File>,
}

/// The files open in this process, by path. Entries are weak: a file is
/// closed with its last handle.
fn registry() -> MutexGuard<'static, HashMap<String, Weak<SharedFile>>> {
    static FILES: OnceLock<Mutex<HashMap<String, Weak<SharedFile>>>> = OnceLock::new();
    FILES.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

/// An exclusive `fcntl` lock on a whole file, released on drop. A wait
/// that a signal interrupts is started again; other errors are ignored
/// (the record is written without the lock).
#[cfg(unix)]
struct FileLock<'f>(&'f File);

#[cfg(unix)]
impl<'f> FileLock<'f> {
    fn exclusive(file: &'f File) -> Self {
        let _ = retry_on_intr(|| fcntl_lock(file, FlockOperation::LockExclusive));
        FileLock(file)
    }
}

#[cfg(unix)]
impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        let _ = fcntl_lock(self.0, FlockOperation::Unlock);
    }
}

#[cfg(not(unix))]
struct FileLock;

#[cfg(not(unix))]
impl FileLock {
    fn exclusive(_: &File) -> Self {
        Self
    }
}

#[cfg(not(unix))]
impl Drop for FileLock {
    fn drop(&mut self) {}
}

fn open_append(name: &str) -> Result<File, String> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .open(name)
        .map_err(|e| format!("Failed to open file: {}: {}", name, io_reason(&e)))
}

/// Whether `name` is still the path of `file`.
fn is_file_at(file: &File, name: &str) -> bool {
    #[cfg(unix)]
    match (file.metadata(), std::fs::metadata(name)) {
        (Ok(open), Ok(at_path)) => open.dev() == at_path.dev() && open.ino() == at_path.ino(),
        _ => false,
    }
    #[cfg(not(unix))]
    {
        // Windows 没有 POSIX dev/ino 接口，存在性检查仍可避免无效句柄写入。
        file.metadata().is_ok() && std::fs::metadata(name).is_ok()
    }
}

impl SharedFile {
    /// Opens `name` for appending (creating it), or returns the handle the
    /// process already has to it.
    pub fn open(name: &str) -> Result<Arc<SharedFile>, String> {
        let mut files = registry();
        if let Some(file) = files.get(name).and_then(Weak::upgrade) {
            return Ok(file);
        }
        let file = Arc::new(SharedFile { name: name.to_string(), file: Mutex::new(open_append(name)?) });
        files.insert(name.to_string(), Arc::downgrade(&file));
        Ok(file)
    }

    /// Appends `msg`.
    pub fn write(&self, msg: &[u8]) -> Result<(), String> {
        // Threads of this process are serialised by the mutex, processes by
        // the fcntl lock.
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if !is_file_at(&file, &self.name) {
            // Rotated away. When the path cannot be opened the write goes
            // to the old file, which is better than nowhere.
            if let Ok(new) = open_append(&self.name) {
                *file = new;
            }
        }
        let _lock = FileLock::exclusive(&file);
        let ret = (&*file).write_all(msg).map_err(|e| format!("failed to write: {}: {}", self.name, io_reason(&e)));
        let _ = (&*file).flush();
        ret
    }

    /// Whether the process has `name` open (for the tests).
    #[cfg(test)]
    pub(crate) fn is_open(name: &str) -> bool {
        registry().get(name).is_some_and(|w| w.strong_count() > 0)
    }
}

impl Drop for SharedFile {
    fn drop(&mut self) {
        // The last handle: forget the file, unless the path was opened again
        // meanwhile (its entry then refers to the new file).
        let mut files = registry();
        if files.get(&self.name).is_some_and(|w| std::ptr::eq(w.as_ptr(), self)) {
            files.remove(&self.name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_while_a_handle_lives() {
        let dir = std::env::temp_dir().join(format!("msrs-shared-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.txt");
        let name = path.to_str().unwrap();

        let a = SharedFile::open(name).unwrap();
        let b = SharedFile::open(name).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        a.write(b"a").unwrap();
        drop(a);
        // Still open: one handle left.
        assert!(SharedFile::is_open(name));
        b.write(b"b").unwrap();
        drop(b);
        assert!(!SharedFile::is_open(name));
        assert_eq!(std::fs::read(&path).unwrap(), b"ab");

        // A rotation: the file is renamed, and the next write goes to a new
        // file at the path; then removed, likewise.
        let log = SharedFile::open(name).unwrap();
        log.write(b"1").unwrap();
        let rotated = dir.join("log.txt.1");
        std::fs::rename(&path, &rotated).unwrap();
        log.write(b"2").unwrap();
        std::fs::remove_file(&path).unwrap();
        log.write(b"3").unwrap();
        assert_eq!(std::fs::read(&rotated).unwrap(), b"ab1");
        assert_eq!(std::fs::read(&path).unwrap(), b"3");
        drop(log);

        let missing = dir.join("no/such/dir.txt");
        let missing = missing.to_str().unwrap();
        assert_eq!(
            SharedFile::open(missing).unwrap_err(),
            format!("Failed to open file: {missing}: No such file or directory")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Two threads write records longer than a pipe holds to a FIFO that
    /// is read slowly: each write takes several system calls, and the
    /// records still arrive whole.
    #[cfg(unix)]
    #[test]
    fn records_of_two_threads_are_not_mixed() {
        use rustix::fs::{CWD, Mode, mkfifoat};
        use std::io::Read;

        const RECORD: usize = 200_000;
        const RECORDS: usize = 4;
        let dir = std::env::temp_dir().join(format!("msrs-shared-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.fifo");
        mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();

        let reader = std::thread::spawn({
            let path = path.clone();
            move || {
                let mut fifo = File::open(path).unwrap();
                let mut read = Vec::new();
                let mut chunk = [0; 4096];
                while read.len() < 2 * RECORDS * RECORD {
                    let n = fifo.read(&mut chunk).unwrap();
                    assert_ne!(n, 0, "the writers closed the FIFO early");
                    read.extend_from_slice(&chunk[..n]);
                    std::thread::yield_now();
                }
                read
            }
        });
        // Opening a FIFO for writing waits for the reader.
        let log = SharedFile::open(path.to_str().unwrap()).unwrap();
        let writers = (*b"ab").map(|byte| {
            let log = log.clone();
            std::thread::spawn(move || {
                for _ in 0..RECORDS {
                    log.write(&vec![byte; RECORD]).unwrap();
                }
            })
        });
        let read = reader.join().unwrap();
        writers.into_iter().for_each(|w| w.join().unwrap());
        for record in read.chunks(RECORD) {
            assert!(record.iter().all(|&b| b == record[0]), "a record has bytes of both threads");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
