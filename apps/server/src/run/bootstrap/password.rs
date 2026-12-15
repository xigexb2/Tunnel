//! 启动服务和独立初始化命令共用同一套管理员密码参数。

use anyhow::{Result, bail};
use clap::{Args, builder::TypedValueParser};
use std::{
    ffi::OsString,
    sync::{Arc, Mutex, PoisonError},
};
use zeroize::{Zeroize, Zeroizing};

/// 密码值仅来自命令行或环境，已有管理员时无需检查。
#[derive(Args, Clone, Default)]
pub(crate) struct AdminPasswordArgs {
    /// 首次部署的管理员密码，已有管理员时忽略
    #[arg(
        long,
        env = "TUNNEL_INIT_ADMIN_PASSWORD",
        hide_env_values = true,
        value_name = "PASSWORD",
        value_parser = clap::builder::OsStringValueParser::new().map(InitialPassword::from_cli)
    )]
    admin_password: Option<InitialPassword>,
}

/// 使用可清零缓冲区在监督器各代之间共享口令。
#[derive(Clone)]
enum InitialPassword {
    Utf8(Arc<Mutex<Zeroizing<String>>>),
    InvalidEncoding,
}

impl InitialPassword {
    fn from_cli(value: OsString) -> Self {
        match value.into_string() {
            Ok(value) => Self::Utf8(Arc::new(Mutex::new(Zeroizing::new(value)))),
            Err(_) => Self::InvalidEncoding,
        }
    }
}

impl AdminPasswordArgs {
    /// 仅在需要初始化管理员时提取密码，在阻塞线程中计算哈希。
    pub(crate) async fn hash(self) -> Result<Zeroizing<String>> {
        let password = match self.admin_password {
            Some(InitialPassword::Utf8(value)) => value,
            Some(InitialPassword::InvalidEncoding) => bail!("初始管理员密码必须使用 UTF-8"),
            None => bail!(
                "首次启动请通过 --admin-password 或 TUNNEL_INIT_ADMIN_PASSWORD 设置初始管理员密码"
            ),
        };
        tokio::task::spawn_blocking(move || {
            let value = password
                .lock()
                .map_err(|_| anyhow::anyhow!("初始管理员密码状态不可用"))?;
            tunnel_management::hash(&value).map(Zeroizing::new)
        })
        .await?
    }

    /// 成功初始化后同时清空监督器保留的副本。
    pub(super) fn clear(&self) {
        if let Some(InitialPassword::Utf8(value)) = &self.admin_password {
            value
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .zeroize();
        }
    }
}
