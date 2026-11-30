//! WebSocket 升级后转发字节流，路由撤权立即关闭两端连接。

use super::{HEAD_TIMEOUT, body::AbortDriver};
use anyhow::Result;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::{io::copy_bidirectional, sync::watch, time::timeout};

pub(super) struct Switched {
    pub(super) frontend: OnUpgrade,
    pub(super) backend: OnUpgrade,
    pub(super) _driver: AbortDriver,
    pub(super) revoked: watch::Receiver<()>,
}

impl Switched {
    pub(super) async fn bridge(self) -> Result<()> {
        let Self {
            frontend,
            backend,
            _driver,
            mut revoked,
        } = self;
        tokio::select! {
            biased;
            _ = revoked.changed() => Ok(()),
            result = async {
                let (client, target) = timeout(HEAD_TIMEOUT, async {
                    tokio::try_join!(frontend, backend)
                })
                .await??;
                copy_bidirectional(&mut TokioIo::new(client), &mut TokioIo::new(target)).await?;
                Ok(())
            } => result,
        }
    }
}
