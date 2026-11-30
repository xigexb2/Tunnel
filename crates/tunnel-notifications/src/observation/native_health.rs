//! 从已发布监听的探测快照推进目标健康告警。

use super::{BATCH, Cursor, event_record};
use anyhow::Result;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;

pub(super) async fn observe(
    state: &State,
    native: &NativeIngress,
    cursor: &mut Cursor,
    now: i64,
) -> Result<()> {
    let rules = cursor.rules(state, "native_target_unhealthy").await?;
    let mut remaining = BATCH;
    for rule in rules {
        cursor.unfinished = Some(rule.clone());
        let observations = {
            let _guard = state.mapping_gate.read().await;
            let routes = state
                .db
                .notification_native_health_routes(
                    &rule,
                    cursor.after_resource.as_deref(),
                    remaining,
                )
                .await?;
            let mut results = Vec::with_capacity(routes.len());
            for (path, enabled) in routes {
                let active = if enabled == 0 {
                    Some(false)
                } else {
                    let members = native.backend_health(&rule.owner, &path).await;
                    if members.iter().any(|member| member.status == "unhealthy") {
                        Some(true)
                    } else if !members.is_empty()
                        && members.iter().all(|member| member.status == "healthy")
                    {
                        Some(false)
                    } else {
                        None
                    }
                };
                results.push((path, active));
            }
            results
        };
        let count = observations.len() as i64;
        for (path, active) in observations {
            if let Some(active) = active {
                state
                    .db
                    .observe_alert(
                        &rule,
                        &event_record(
                            &rule,
                            &path,
                            active,
                            now,
                            "原生映射目标健康异常",
                            "原生映射目标健康告警已解除",
                        ),
                    )
                    .await?;
            }
            cursor.after_resource = Some(path);
        }
        if count >= remaining {
            return Ok(());
        }
        cursor.finish(rule);
        remaining -= count;
    }
    Ok(())
}
