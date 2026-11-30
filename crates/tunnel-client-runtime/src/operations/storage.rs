//! 运维文件均在受限设备目录内创建，文档读写尺寸固定有界。

use anyhow::{Context, Result, ensure};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, DirBuilder, OpenOptions},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::{self, ErrorKind, Read, Write},
    path::Path,
};

const DIRECTORY: &str = "operations";
const DOCUMENT_LIMIT: u64 = 4096;

pub(super) struct Directory(Dir);

impl Directory {
    pub(super) fn open(identity: &Path, create: bool) -> Result<Option<Self>> {
        let identity = match Dir::open_ambient_dir(identity, ambient_authority()) {
            Ok(identity) => identity,
            Err(error) if !create && error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("打开设备身份目录"),
        };
        if create {
            let builder = DirBuilder::new();
            #[cfg(unix)]
            let builder = {
                use cap_std::fs::DirBuilderExt;
                let mut builder = builder;
                builder.mode(0o700);
                builder
            };
            match identity.create_dir_with(DIRECTORY, &builder) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error).context("创建设备运维目录"),
            }
        }
        match identity.open_dir_nofollow(DIRECTORY) {
            Ok(dir) => {
                #[cfg(unix)]
                {
                    use cap_std::fs::PermissionsExt;
                    ensure!(
                        dir.dir_metadata()?.permissions().mode() & 0o077 == 0,
                        "设备运维目录仅允许所属账号访问"
                    );
                }
                Ok(Some(Self(dir)))
            }
            Err(error) if !create && error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context("打开设备运维目录"),
        }
    }

    pub(super) fn lock_file(&self, name: &str, create: bool) -> io::Result<File> {
        let mut options = secure_options();
        options.read(true).write(true).create(create);
        self.file(name, &options)
    }

    pub(super) fn read<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let mut options = secure_options();
        options.read(true);
        let file = match self.file(name, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("读设备运维文档"),
        };
        let mut bytes = Vec::new();
        file.take(DOCUMENT_LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= DOCUMENT_LIMIT, "设备运维文档超限");
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| anyhow::anyhow!("设备运维文档格式无效"))
    }

    pub(super) fn write(&self, name: &str, content: &impl Serialize) -> Result<()> {
        let staged = format!(".{name}.tmp");
        match self.0.remove_file(&staged) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("清理暂存运维文档"),
        }
        let mut options = secure_options();
        options.write(true).create_new(true);
        let bytes = serde_json::to_vec(content)?;
        ensure!(bytes.len() as u64 <= DOCUMENT_LIMIT, "设备运维文档超限");
        let mut file = self.file(&staged, &options)?;
        file.write_all(&bytes)?;
        drop(file);
        self.0
            .rename(&staged, &self.0, name)
            .context("发布设备运维文档")
    }

    pub(super) fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove_file(name)
    }

    fn file(&self, name: &str, options: &OpenOptions) -> io::Result<File> {
        let file = self.0.open_with(name, options)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "设备运维文件须为普通文件",
            ));
        }
        Ok(file.into_std())
    }
}

fn secure_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    options
}
