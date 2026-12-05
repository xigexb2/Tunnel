//! 将交互关闭和服务管理器停止统一为运行任务的退出信号

use anyhow::{Context, Result};

/// 等待当前平台受支持的关闭信号并传播监听错误
pub(crate) async fn shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).context("订阅进程终止信号")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.context("订阅控制台退出信号"),
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(windows)]
    {
        let mut console_break =
            tokio::signal::windows::ctrl_break().context("订阅控制台中断信号")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.context("订阅控制台退出信号"),
            _ = console_break.recv() => Ok(()),
        }
    }
    #[cfg(not(any(unix, windows)))]
    tokio::signal::ctrl_c().await.context("订阅退出信号")
}
