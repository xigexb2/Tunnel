//! 由当前网关代次运行 DNS-01 签发任务。

mod lego;

use anyhow::Result;
use std::{future::pending, path::PathBuf, sync::Arc};
use tunnel_management::acme::{Availability, Issuer};
use tunnel_session::State;

/// 持有可选的本地 ACME 签发器，生命周期与网关代次一致
pub(crate) struct Renewal(Option<Arc<dyn Issuer>>);

impl Renewal {
    /// 配置指定的 ACME 程序。缺省时关闭 DNS-01 自动签发
    pub(crate) fn load(executable: Option<PathBuf>, staging: bool) -> Result<Self> {
        let Some(executable) = executable else {
            return Ok(Self(None));
        };
        if !lego::Lego::SUPPORTS_PQC {
            tracing::warn!(
                "业务证书要求 ML-DSA-87，内置 Let's Encrypt 签发已停用，请导入 PQC 证书链"
            );
            return Ok(Self(None));
        }
        let directory = std::env::temp_dir().join(format!("tunnel-acme-{}", std::process::id()));
        let issuer = lego::Lego::new(executable, directory, staging)?;
        Ok(Self(Some(Arc::new(issuer))))
    }

    /// 向管理面报告当前进程可用的签发能力
    pub(crate) fn availability(&self) -> Availability {
        Availability(self.0.is_some())
    }

    /// 监督当前运行代次的 DNS-01 签发任务。取消时回收子进程
    pub(crate) async fn run(&self, state: Arc<State>) {
        let Some(issuer) = &self.0 else {
            return pending().await;
        };
        // 代次退出时直接撤销此任务和当前签发进程。
        let (_keep_open, stop) = tokio::sync::watch::channel(false);
        tunnel_management::acme::run(state, issuer.clone(), stop).await;
    }
}
