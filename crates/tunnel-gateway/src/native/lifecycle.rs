//! 独占监听释放和存量连接回收分别确认

use super::{NativeIngress, Running, receipts};
use tokio::sync::oneshot;
use tunnel_session::State;

impl NativeIngress {
    pub async fn remove(&self, owner: &str, path: String) {
        let previous = self
            .listeners
            .lock()
            .await
            .remove(&(owner.to_owned(), path));
        if let Some(previous) = previous {
            previous.stop().await;
        }
    }

    /// 收回独占监听后确认停用，旧连接由其原代次的排空期限管理。
    pub async fn drain_disabled(&self, state: &State, owner: &str, path: &str) {
        let previous = self
            .listeners
            .lock()
            .await
            .remove(&(owner.to_owned(), path.to_owned()));
        if let Some(previous) = previous {
            previous.drain().await;
        }
        receipts::finish(state, owner, path, None, true).await;
    }
}

impl Running {
    pub(super) async fn stop(self) {
        drop(self.route);
        if let Err(error) = self.task.await {
            tracing::error!(%error, "原生监听任务异常退出");
        }
    }

    async fn drain(mut self) {
        let (released, confirmed) = oneshot::channel();
        // 持有路由发送端直到监听明确释放，避免被视作强制停用。
        let requested = self
            .drain
            .take()
            .is_some_and(|drain| drain.send(released).is_ok());
        if requested && confirmed.await.is_ok() {
            return;
        }
        self.stop().await;
    }
}
