//! 通过待确认批次的年龄观察统计写入积压。

use super::{BATCH, event_record};
use anyhow::Result;
use std::sync::atomic::Ordering;
use tunnel_session::State;

const BACKLOG_MS: i64 = 30_000;

/// 按规则分页，用最早未确认批次的墙钟时间判断积压
pub(super) async fn observe(state: &State, cursor: &mut Option<String>, now: i64) -> Result<()> {
    let rules = state
        .db
        .notification_rules_for_kind("flow_collection_delayed", cursor.as_deref(), BATCH)
        .await?;
    if rules.is_empty() {
        *cursor = None;
        return Ok(());
    }
    // 采样器可能正在等待数据库，读取原子时间戳可避免等待采样锁。
    let pending = state.history.flow_pending_at_ms.load(Ordering::Relaxed);
    let active = pending > 0 && now.saturating_mul(1_000).saturating_sub(pending) >= BACKLOG_MS;
    for rule in rules {
        let observation = event_record(
            &rule,
            "gateway",
            active,
            now,
            "流量统计批次长时间未确认",
            "流量统计写入已经恢复",
        );
        state.db.observe_alert(&rule, &observation).await?;
        *cursor = Some(rule.id);
    }
    Ok(())
}
