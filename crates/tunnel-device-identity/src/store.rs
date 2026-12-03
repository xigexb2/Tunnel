//! 本地证书申请与活动身份由同一个卷锁串行提交。

use super::{Pending, StoredIdentity};
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Read},
    path::Path,
};
use tunnel_pki::{self as pki, Identity};
use uuid::Uuid;

const CURRENT: &str = "current.json";
const PENDING: &str = "pending.json";
const MAX_DOCUMENT: u64 = 128 * 1024;

pub(super) struct IdentityStore<'a> {
    dir: &'a Path,
    _lock: File,
}

impl<'a> IdentityStore<'a> {
    pub(super) fn lock(dir: &'a Path) -> Result<Self> {
        let mut create = DirBuilder::new();
        create.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            create.mode(0o700);
        }
        create.create(dir).context("创建设备身份目录")?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(dir.join("identity.lock"))
            .context("打开设备身份轮换锁")?;
        lock.try_lock()
            .context("设备身份正在签发或轮换，稍后重试")?;
        Ok(Self { dir, _lock: lock })
    }

    pub(super) fn current(dir: &Path) -> Result<Option<StoredIdentity>> {
        read_json(&dir.join(CURRENT), false).context("读取已提交设备身份")
    }

    pub(super) fn pending(
        &self,
        old: Option<&Identity>,
        operation_id: Option<Uuid>,
        device_key_fingerprint: Option<&str>,
    ) -> Result<Pending> {
        let previous = old.map(|identity| pki::fingerprint(identity.chain.as_bytes()));
        if let Some(saved) = read_json::<Pending>(&self.dir.join(PENDING), false)?
            && !old.is_some_and(|identity| identity.key == saved.key)
            && saved.previous == previous
            && saved.operation_id.is_none_or(|id| Some(id) == operation_id)
            && saved.device_key_fingerprint.as_deref() == device_key_fingerprint
        {
            return Ok(saved);
        }
        let (key, csr) = pki::make_csr(None)?;
        let pending = Pending {
            key,
            csr,
            operation_id,
            previous,
            device_key_fingerprint: device_key_fingerprint.map(str::to_owned),
        };
        self.write(PENDING, &pending)?;
        Ok(pending)
    }

    pub(super) fn install(&self, identity: &StoredIdentity) -> Result<()> {
        self.replace_current(identity)?;
        // 当前代次与候选使用同一把密钥时，重试会忽略遗留申请。
        let _ = fs::remove_file(self.dir.join(PENDING));
        Ok(())
    }

    pub(super) fn replace_current(&self, identity: &StoredIdentity) -> Result<()> {
        self.write(CURRENT, identity)
    }

    fn write(&self, name: &str, value: &impl Serialize) -> Result<()> {
        // 进程被强杀时只留下固定暂存文件，下一任锁持有者可安全清理。
        let staged = self.dir.join(format!(".{name}.tmp"));
        match fs::remove_file(&staged) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("清理未提交设备身份文件"),
        }
        pki::write_new(&staged, &serde_json::to_vec(value)?)?;
        fs::rename(&staged, self.dir.join(name)).context("提交设备身份文件")?;
        #[cfg(unix)]
        File::open(self.dir)?
            .sync_all()
            .context("同步设备身份目录")?;
        Ok(())
    }
}

pub(super) fn read_json<T: DeserializeOwned>(path: &Path, private: bool) -> Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(metadata.is_file(), "设备身份必须为普通文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "设备身份必须为普通文件");
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "客户端证书包包含私钥，仅允许文件所有者访问"
        );
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut bytes = Vec::new();
    file.take(MAX_DOCUMENT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_DOCUMENT,
        "设备身份文件超过 128 KiB"
    );
    Ok(Some(serde_json::from_slice(&bytes)?))
}
