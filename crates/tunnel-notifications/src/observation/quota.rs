//! 基于持久化预算预留，按比例推进映射硬配额告警。

use super::{BATCH, Cursor, event_record};
use anyhow::Result;
use tunnel_session::State;

pub(super) async fn observe(state: &State, cursor: &mut Cursor, now: i64) -> Result<()> {
    let rules = cursor.rules(state, "route_quota_threshold").await?;
    let mut remaining = BATCH;
    for rule in rules {
        cursor.unfinished = Some(rule.clone());
        let observations = state
            .db
            .notification_route_quotas(&rule, cursor.after_resource.as_deref(), remaining)
            .await?;
        let count = observations.len() as i64;
        for row in observations {
            // 触发和恢复使用不同的预留比例，减少临界值附近的频繁翻转
            let threshold = if row.status == "firing" { 85 } else { 90 };
            let active = row.enabled == 1
                && (reached(row.ingress_reserved, row.ingress_limit, threshold)
                    || reached(row.egress_reserved, row.egress_limit, threshold));
            state
                .db
                .observe_alert(
                    &rule,
                    &event_record(
                        &rule,
                        &row.path,
                        active,
                        now,
                        "映射硬配额预留达到阈值",
                        if row.enabled == 1 {
                            "当前流量预留未达到配额告警阈值。"
                        } else {
                            "当前映射已不再检测流量配额。"
                        },
                    ),
                )
                .await?;
            cursor.after_resource = Some(row.path);
        }
        if count >= remaining {
            return Ok(());
        }
        cursor.finish(rule);
        remaining -= count;
    }
    Ok(())
}

fn reached(reserved: i64, limit: i64, threshold: i128) -> bool {
    // 预留值可接近 BIGINT 上限，扩宽后比较，避免溢出和浮点舍入。
    limit >= 0 && i128::from(reserved) * 100 >= i128::from(limit) * threshold
}
