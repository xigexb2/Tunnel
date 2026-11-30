//! 初始管理员密码有界读取，且仅用于生成入库哈希

use anyhow::{Context, Result, anyhow, ensure};
use std::{env, fs::File, io::Read, path::PathBuf};
use zeroize::Zeroizing;

const PASSWORD_BYTES: u64 = 256;

pub(super) fn initial_hash(path: Option<PathBuf>) -> Result<Zeroizing<String>> {
    let hash = match path {
        Some(path) => {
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
        None => {
            let password =
                Zeroizing::new(
                    env::var("XIGEXB_ADMIN_PASSWORD").map_err(|error| match error {
                        env::VarError::NotPresent => {
                            anyhow!("首次启动需要 --admin-password-file 或 XIGEXB_ADMIN_PASSWORD")
                        }
                        env::VarError::NotUnicode(_) => anyhow!("初始管理员密码必须使用 UTF-8"),
                    })?,
                );
            tunnel_management::hash(&password)?
        }
    };
    Ok(Zeroizing::new(hash))
}
