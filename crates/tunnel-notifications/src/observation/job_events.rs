//! 限量消费已提交的任务事件，空闲时推进告警等待窗口。

use anyhow::Result;
use tunnel_session::State;

const BATCHES_PER_TICK: usize = 8;

pub(super) async fn observe(state: &State, now: i64) -> Result<()> {
    for _ in 0..BATCHES_PER_TICK {
        if !state.db.consume_job_notification().await? {
            return state.db.settle_job_notifications(now).await;
        }
    }
    Ok(())
}
