//! 定期校验本地配置，应用可独立撤销的授权快照

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use russh::keys::{HashAlg, ssh_key::Fingerprint};

use super::{config, policy::Policy};

const RELOAD_INTERVAL: Duration = Duration::from_secs(2);

/// 轮询本地授权文件，校验成功后为后续认证发布新快照
pub(super) async fn run(
    path: PathBuf,
    bind: SocketAddr,
    host_fingerprint: Fingerprint,
    policy: Arc<Policy>,
    mut applied_bytes: Arc<[u8]>,
) -> Result<()> {
    let mut previous_error = None;
    loop {
        tokio::time::sleep(RELOAD_INTERVAL).await;
        let path = path.clone();
        let applied = applied_bytes.clone();
        let candidate = tokio::task::spawn_blocking(move || -> Result<_> {
            let bytes = config::read_policy_file(&path)?;
            if *applied == *bytes {
                return Ok(None);
            }
            let (key, users) = config::parse(&path, bind, &bytes)?;
            ensure!(
                key.fingerprint(HashAlg::Sha256) == host_fingerprint,
                "热更新授权要求 SSH 主机密钥保持一致"
            );
            Ok(Some((Arc::<[u8]>::from(bytes), users)))
        })
        .await
        .context("SSH 授权重载任务异常退出")?;
        match candidate {
            Ok(Some((bytes, users))) => {
                let identities = users.len();
                policy.replace(users);
                applied_bytes = bytes;
                previous_error = None;
                tracing::info!(identities, "SSH 网关授权配置已重载");
            }
            Ok(None) => previous_error = None,
            Err(error) => {
                let summary = error.to_string();
                if previous_error.as_ref() != Some(&summary) {
                    tracing::warn!(%error, "SSH 网关授权重载失败，继续使用已生效的配置");
                    previous_error = Some(summary);
                }
            }
        }
    }
}
