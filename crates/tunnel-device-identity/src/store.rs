//! 本地证书申请与活动身份由同一个卷锁串行提交。

use super::{Pending, StoredIdentity};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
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

mod document;

/// 绑定身份目录与独占文件锁，释放实例时由操作系统归还锁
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
        let mut options = identity_open_options();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(dir.join("identity.lock"))
            .context("打开设备身份轮换锁")?;
        ensure!(lock.metadata()?.is_file(), "设备身份轮换锁须为普通文件");
        lock.try_lock()
            .context("设备身份正在签发或轮换，稍后重试")?;
        Ok(Self { dir, _lock: lock })
    }

    pub(super) fn current(dir: &Path) -> Result<Option<StoredIdentity>> {
        Ok(document::read(dir, CURRENT)
            .context("读取已提交设备身份")?
            .map(|record| record.value))
    }

    /// 启动时先由调用方验证完整身份，验证失败时不改动原卷。
    pub(super) fn load_current(&self) -> Result<Option<document::Loaded<StoredIdentity>>> {
        document::read(self.dir, CURRENT).context("读取已提交设备身份")
    }

    /// 先处理候选文件，最后提交主身份。中断重启时两种文件各自独立识别。
    pub(super) fn upgrade(&self, replacement: Option<Vec<u8>>) -> Result<()> {
        if let Some(bytes) = replacement {
            self.load_pending(None)?;
            self.commit(CURRENT, &bytes)?;
        }
        Ok(())
    }

    fn load_pending(&self, enrollment: Option<&str>) -> Result<Option<Pending>> {
        let Some(record) = self.checked_pending()? else {
            return Ok(None);
        };
        if let Some(fingerprint) = enrollment {
            ensure!(
                record.value.enrollment_key_fingerprint.as_deref() == Some(fingerprint),
                "本机已有其他身份申请，请使用原客户端 key 或独立身份目录"
            );
        }
        if let Some(bytes) = record.replacement {
            self.commit(PENDING, &bytes)?;
        }
        Ok(Some(record.value))
    }

    /// 格式封装只标识版本，复用或清理申请前仍需核对签名与原始候选私钥。
    fn checked_pending(&self) -> Result<Option<document::Loaded<Pending>>> {
        let record = document::read::<Pending>(self.dir, PENDING)?;
        if let Some(record) = &record {
            document::verify_pending(&record.value)?;
        }
        Ok(record)
    }

    /// 只复用匹配旧证书与申请操作的候选密钥，避免重试变成另一份申请
    pub(super) fn pending(&self, old: &Identity, operation_id: Option<Uuid>) -> Result<Pending> {
        let previous = Some(pki::fingerprint(old.chain.as_bytes()));
        if let Some(saved) = self.load_pending(None)?
            && old.key != saved.key
            && saved.previous == previous
            && saved.operation_id.is_none_or(|id| Some(id) == operation_id)
        {
            return Ok(saved);
        }
        let (key, csr) = pki::make_csr(None)?;
        let pending = Pending {
            key,
            csr,
            enrollment_key_fingerprint: None,
            operation_id,
            previous,
        };
        self.write(PENDING, &pending)?;
        Ok(pending)
    }

    /// 首次领证更换登记密钥时隔离尚未提交的申请，保留每个登记密钥的重试凭据
    pub(super) fn pending_enrollment(
        &self,
        fingerprint: &str,
        previous_key: Option<&str>,
    ) -> Result<Pending> {
        if let Some(saved) = self.load_pending(None)? {
            let prior = saved
                .enrollment_key_fingerprint
                .as_deref()
                .context("本机已有换证申请，请保留原身份目录并联系管理员恢复")?;
            if prior == fingerprint {
                return Ok(saved);
            }
            ensure!(
                previous_key.is_none() && !self.dir.join(CURRENT).try_exists()?,
                "本机已有其他身份申请，请使用原客户端密钥或独立身份目录"
            );
            // 连接中断不代表服务端未签发，旧申请必须连同私钥原样保留。
            let archive = self.enrollment_archive(prior)?;
            let archive = IdentityStore::lock(&archive)?;
            self.move_enrollment_to(&archive)?;
        }
        if previous_key.is_none() {
            let archive = self.enrollment_archive(fingerprint)?;
            if archive.try_exists()? {
                let archive = IdentityStore::lock(&archive)?;
                if let Some(saved) = archive.load_pending(Some(fingerprint))? {
                    archive.move_enrollment_to(self)?;
                    return Ok(saved);
                }
            }
        }
        // 已落盘的私钥可直接证明持有原申请，只有新密钥才需要写入待确认文件。
        self.enrollment_request(fingerprint, previous_key)
    }

    /// 指纹由本机计算或已通过候选文档的定长字符集校验，归档路径不得指向链接
    pub(super) fn enrollment_archive(&self, fingerprint: &str) -> Result<std::path::PathBuf> {
        let path = self.dir.join(format!("enrollment-{fingerprint}"));
        match fs::symlink_metadata(&path) {
            Ok(metadata) => ensure!(metadata.is_dir(), "申请归档目录无效"),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(path)
    }

    /// 持有源和目标卷锁时转移原申请，进程中断后可按登记密钥指纹找回
    fn move_enrollment_to(&self, target: &IdentityStore<'_>) -> Result<()> {
        for path in [
            self.dir.join(CURRENT),
            target.dir.join(CURRENT),
            target.dir.join(PENDING),
        ] {
            match fs::symlink_metadata(path) {
                Ok(_) => anyhow::bail!("目录已有身份或申请，请使用独立身份目录"),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("核对首次领证申请目录"),
            }
        }
        fs::rename(self.dir.join(PENDING), target.dir.join(PENDING))
            .context("转移未确认的首次领证申请")?;
        #[cfg(unix)]
        {
            File::open(target.dir)?.sync_all()?;
            File::open(self.dir)?.sync_all()?;
        }
        Ok(())
    }

    /// 新登记密钥的独立目录只允许持有同一申请，不得修改其他设备
    pub(super) fn pending_key_reset(&self, fingerprint: &str) -> Result<Pending> {
        ensure!(self.load_current()?.is_none(), "新申请目录已有设备身份");
        match self.load_pending(Some(fingerprint))? {
            Some(pending) => Ok(pending),
            None => self.new_pending_enrollment(fingerprint),
        }
    }

    /// 服务端确认原候选失效或管理员已更换登记密钥时生成新的持钥证明
    pub(super) fn new_pending_enrollment(&self, fingerprint: &str) -> Result<Pending> {
        self.enrollment_request(fingerprint, None)
    }

    fn enrollment_request(&self, fingerprint: &str, previous_key: Option<&str>) -> Result<Pending> {
        let (key, csr) = pki::make_csr(previous_key)?;
        let pending = Pending {
            key,
            csr,
            enrollment_key_fingerprint: Some(fingerprint.to_owned()),
            operation_id: None,
            previous: None,
        };
        if previous_key.is_none() {
            self.write(PENDING, &pending)?;
        }
        Ok(pending)
    }

    pub(super) fn install(&self, identity: &StoredIdentity) -> Result<()> {
        // 首次从部署文件初始化时，不覆盖同目录尚未完成的其他领证申请。
        let pending = self.checked_pending()?;
        let consumed = pending.as_ref().is_some_and(|record| {
            record.value.key == identity.identity.key
                && record
                    .value
                    .enrollment_key_fingerprint
                    .as_ref()
                    .is_none_or(|fingerprint| fingerprint == &identity.device_key_fingerprint)
        });
        ensure!(
            pending.is_none() || consumed || self.dir.join(CURRENT).try_exists()?,
            "本机已有其他身份申请，请继续原申请或指定独立身份目录"
        );
        self.replace_current(identity)?;
        // 只有本次已提交的候选可以清理。其他申请由下一次轮换按原证书指纹重新判断。
        if consumed {
            self.clear_pending();
        }
        Ok(())
    }

    /// 仅在持有卷锁且当前身份已提交后清除本次完成的申请
    pub(super) fn clear_pending(&self) {
        let _ = fs::remove_file(self.dir.join(PENDING));
    }

    /// 原子更新当前身份文件，保留可能仍在等待确认的换证请求
    pub(super) fn replace_current(&self, identity: &StoredIdentity) -> Result<()> {
        self.write(CURRENT, identity)
    }

    fn write(&self, name: &str, value: &impl Serialize) -> Result<()> {
        self.commit(name, &document::encode(name, value)?)
    }

    fn commit(&self, name: &str, bytes: &[u8]) -> Result<()> {
        // 进程被强杀时只留下固定暂存文件，下一任锁持有者可安全清理。
        let staged = self.dir.join(format!(".{name}.tmp"));
        match fs::remove_file(&staged) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("清理未提交设备身份文件"),
        }
        pki::write_new(&staged, bytes)?;
        fs::rename(&staged, self.dir.join(name)).context("提交设备身份文件")?;
        #[cfg(unix)]
        File::open(self.dir)?
            .sync_all()
            .context("同步设备身份目录")?;
        Ok(())
    }
}

/// 有界读取普通文件，Unix 上要求私钥文件仅对所有者开放
pub(super) fn read_identity_file(
    path: &Path,
    limit: u64,
    private: bool,
) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(metadata.is_file(), "设备身份必须为普通文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let file = identity_open_options().open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "设备身份必须为普通文件");
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "设备身份文件包含私钥，仅允许文件所有者访问"
        );
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "设备身份文件超过 {} 字节",
        limit
    );
    Ok(Some(bytes))
}

/// 在打开时约束最终路径组件，由调用方核对已打开句柄的类型和权限。
fn identity_open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}
