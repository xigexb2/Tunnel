//! 初始管理员密码有界读取，且仅用于生成入库哈希

use anyhow::{Context, Result, bail, ensure};
use std::{
    ffi::OsString,
    fs::File,
    io::Read,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};
use zeroize::{Zeroize, Zeroizing};

const PASSWORD_BYTES: u64 = 256;

/// 保存可清零的 UTF-8 初始密码，或延迟报告命令行编码错误
#[derive(Clone)]
pub(super) enum InitialPassword {
    Utf8(Arc<Mutex<Zeroizing<String>>>),
    InvalidEncoding,
}

impl InitialPassword {
    /// 接收命令行密码并交由可清零对象管理
    pub(super) fn from_cli(value: OsString) -> Self {
        match value.into_string() {
            Ok(value) => Self::from_config(Zeroizing::new(value)),
            Err(_) => Self::InvalidEncoding,
        }
    }

    /// 接管已从配置文件读取的密码缓冲区
    pub(super) fn from_config(value: Zeroizing<String>) -> Self {
        Self::Utf8(Arc::new(Mutex::new(value)))
    }

    /// 初始化成功后清理监督进程各代共用的初始口令。
    pub(super) fn clear(&self) {
        if let Self::Utf8(value) = self {
            value
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .zeroize();
        }
    }
}

/// 仅在需要初始化管理员时提取并哈希初始密码
pub(super) fn initial_hash(
    direct: Option<InitialPassword>,
    path: Option<PathBuf>,
) -> Result<Zeroizing<String>> {
    let hash = match (direct, path) {
        (Some(InitialPassword::Utf8(password)), _) => {
            let value = password
                .lock()
                .map_err(|_| anyhow::anyhow!("初始管理员密码状态不可用"))?;
            tunnel_management::hash(&value)?
        }
        (Some(InitialPassword::InvalidEncoding), _) => bail!("初始管理员密码必须使用 UTF-8"),
        (None, Some(path)) => {
            ensure!(
                path.metadata().context("检查初始管理员密码文件")?.is_file(),
                "初始管理员密码必须使用普通文件"
            );
            let file = File::open(path).context("打开初始管理员密码文件")?;
            ensure!(file.metadata()?.is_file(), "初始管理员密码必须使用普通文件");
            let mut value = Zeroizing::new(String::new());
            file.take(PASSWORD_BYTES + 3)
                .read_to_string(&mut value)
                .context("读取初始管理员密码文件")?;
            let password = value
                .strip_suffix("\r\n")
                .or_else(|| value.strip_suffix('\n'))
                .unwrap_or(&value);
            tunnel_management::hash(password)?
        }
        (None, None) => bail!("首次启动需要设置初始管理员密码或密码文件"),
    };
    Ok(Zeroizing::new(hash))
}
