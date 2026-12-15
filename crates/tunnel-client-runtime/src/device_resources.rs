//! 原生控制连接独占采样状态。系统调用在阻塞线程执行，不占用心跳和工作流的调度线程。

use futures_util::Stream;
use tunnel_protocol::device_resources::Report;

#[cfg(target_os = "linux")]
mod cgroup;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod system;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(super) fn reports() -> impl Stream<Item = Report> {
    use std::time::Duration;
    use tokio::{
        sync::Semaphore,
        task::spawn_blocking,
        time::{Instant, sleep_until},
    };

    const INTERVAL: Duration = Duration::from_secs(15);
    // 快速重连时，前一代未完成的阻塞调用仍持有名额，避免堆积采样任务。
    static SLOTS: Semaphore = Semaphore::const_new(1);
    futures_util::stream::unfold(
        (None::<system::Sampler>, Instant::now()),
        |(mut sampler, mut due)| async move {
            loop {
                sleep_until(due).await;
                let permit = SLOTS.acquire().await.ok()?;
                let state = sampler.take();
                let result = spawn_blocking(move || {
                    let _permit = permit;
                    let mut state = state.unwrap_or_else(system::Sampler::warm);
                    let report = state.report();
                    (state, report)
                })
                .await;
                due = Instant::now() + INTERVAL;
                if let Ok((state, report)) = result {
                    if report.validate().is_ok() {
                        return Some((report, (Some(state), due)));
                    }
                    sampler = Some(state);
                }
                tracing::debug!("本轮系统资源采集不可用，等待下次采样");
            }
        },
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(super) fn reports() -> impl Stream<Item = Report> {
    futures_util::stream::pending()
}
