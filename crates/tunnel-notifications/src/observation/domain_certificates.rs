//! 按域名归属推进公网证书到期告警及更新后的恢复事件。

use super::{BATCH, Cursor, event_record};
use anyhow::Result;
use tunnel_session::State;

const WARNING_SECS: i64 = 14 * 86_400;

/// 按规则和域名游标采样，证书移除同样会解除到期状态
pub(super) async fn observe(state: &State, cursor: &mut Cursor, now: i64) -> Result<()> {
    let rules = cursor
        .rules(state, "public_domain_certificate_expiry")
        .await?;
    let warning_at = now.saturating_add(WARNING_SECS);
    let mut remaining = BATCH;
    for rule in rules {
        cursor.unfinished = Some(rule.clone());
        let domains = state
            .db
            .observe_domain_certificates(
                &rule,
                cursor.after_resource.as_deref(),
                warning_at,
                remaining,
            )
            .await?;
        let count = domains.len() as i64;
        for domain in domains {
            let active = domain.expires_at.is_some_and(|expiry| expiry <= warning_at);
            let mut observation = event_record(
                &rule,
                &domain.resource_id,
                active,
                now,
                "公网域名证书即将到期",
                "公网域名证书到期告警已解除",
            );
            observation.body = match (domain.host, domain.expires_at) {
                (Some(host), Some(expiry)) if expiry <= now => {
                    format!("域名 {host} 的业务证书已到期。")
                }
                (Some(host), Some(_)) if active => {
                    format!("域名 {host} 的业务证书将在 14 天内到期。")
                }
                (Some(host), Some(_)) => format!("域名 {host} 的业务证书已恢复有效期。"),
                _ => "对应业务证书已从域名资源移除。".to_owned(),
            };
            state.db.observe_alert(&rule, &observation).await?;
            cursor.after_resource = Some(domain.resource_id);
        }
        if count >= remaining {
            return Ok(());
        }
        cursor.finish(rule);
        remaining -= count;
    }
    Ok(())
}
