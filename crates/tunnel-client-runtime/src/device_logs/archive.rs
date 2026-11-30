//! 固定目录内的设备事件轮换文件。

use std::{
    fs::{File, TryLockError},
    io::{self, ErrorKind, Write},
    path::Path,
};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use tokio::sync::mpsc;
use tunnel_protocol::device_logs::Record;

const ACTIVE: &str = "device-events.log";
const ARCHIVES: u8 = 3;
const FILE_LIMIT: u64 = 256 * 1024;

pub(super) fn write(identity: &Path, mut records: mpsc::Receiver<Record>) -> io::Result<()> {
    let result = (|| {
        let mut archive = Archive::open(identity)?;
        while let Some(record) = records.blocking_recv() {
            archive.append(record)?;
        }
        archive.file()?.sync_data()
    })();
    if result.is_err() {
        // 设备连接可继续运行，诊断不输出路径或文件内容。
        tracing::warn!("设备事件日志文件不可写");
    }
    result
}

struct Archive {
    directory: Dir,
    _lock: File,
    file: Option<File>,
    size: u64,
}

impl Archive {
    fn open(identity: &Path) -> io::Result<Self> {
        let identity = Dir::open_ambient_dir(identity, ambient_authority())?;
        let builder = cap_std::fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use cap_std::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        match identity.create_dir_with("logs", &builder) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let directory = identity.open_dir_nofollow("logs")?;
        let lock = open_file(&directory, "device-events.lock", false)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => {
                io::Error::new(ErrorKind::WouldBlock, "设备事件日志已有写入进程")
            }
            TryLockError::Error(error) => error,
        })?;
        let file = open_file(&directory, ACTIVE, true)?;
        let size = file.metadata()?.len();
        Ok(Self {
            directory,
            _lock: lock,
            file: Some(file),
            size,
        })
    }

    fn append(&mut self, record: Record) -> io::Result<()> {
        let line = format!(
            "{} {} {}\n",
            record.occurred_at,
            record.event.level(),
            record.event.code()
        );
        let size = line.len() as u64;
        if self.size.saturating_add(size) > FILE_LIMIT {
            self.rotate()?;
        }
        self.file()?.write_all(line.as_bytes())?;
        self.size += size;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file()?.sync_data()?;
        drop(self.file.take());
        for index in (1..=ARCHIVES).rev() {
            let previous = if index == 1 {
                ACTIVE.to_owned()
            } else {
                suffix(index - 1)
            };
            let next = suffix(index);
            match self.directory.rename(&previous, &self.directory, &next) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let file = open_file(&self.directory, ACTIVE, true)?;
        self.size = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }

    fn file(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("活动设备日志未打开"))
    }
}

fn open_file(directory: &Dir, name: &str, append: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .create(true)
        .write(true)
        .append(append)
        .read(!append)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    let file = directory.open_with(name, &options)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "设备事件日志须为普通文件",
        ));
    }
    Ok(file.into_std())
}

fn suffix(index: u8) -> String {
    format!("{ACTIVE}.{index}")
}
