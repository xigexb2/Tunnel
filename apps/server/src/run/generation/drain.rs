//! 在退出网关代次时等待指定任务释放资源，并在管理响应结束后落盘统计。
//!
//! author: xigexb
//! data: 2026-12-12T13:48:48+08:00
//! since: 0.0.2

use anyhow::Result;
use futures_util::future::FusedFuture;
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;
use tunnel_session::State;

/// 指标入口自行处理关闭信号，并在回收失败时记录错误。
pub(super) async fn metrics(task: impl FusedFuture<Output = Result<()>>) {
    if !task.is_terminated()
        && let Err(error) = task.await
    {
        tracing::warn!(%error, "关闭指标入口失败");
    }
}

/// 等待 MQTT 连接释放，超时后由代次结束回收剩余连接。
pub(super) async fn mqtt(task: impl FusedFuture<Output = Result<()>>) {
    if !task.is_terminated() {
        let _ = timeout(Duration::from_secs(9), task).await;
    }
}

/// 等待单个兼容协议入口回收会话和监听，并区分错误与超时。
pub(super) async fn protocol(name: &str, task: impl FusedFuture<Output = Result<()>>) {
    if task.is_terminated() {
        return;
    }
    match timeout(Duration::from_secs(5), task).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error, "关闭 {name} 入口失败"),
        Err(_) => tracing::warn!("关闭 {name} 入口超时"),
    }
}

/// 先送完管理入口正在处理的响应，再限时刷新历史与客户端协议统计。
pub(super) async fn management(task: impl FusedFuture<Output = Result<()>>, state: &Arc<State>) {
    if !task.is_terminated() {
        let _ = timeout(Duration::from_secs(3), task).await;
    }
    let _ = timeout(Duration::from_secs(5), async {
        tokio::join!(
            tunnel_management::flush_history(state),
            state.client_protocols.flush()
        )
        .0
    })
    .await;
}
