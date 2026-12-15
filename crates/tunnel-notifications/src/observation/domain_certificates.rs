//! 按域名归属推进公网证书到期告警及更新后的恢复事件。

use super::{BATCH, Cursor, event_record};
use anyhow::Result;
use tunnel_session::State;

const DAY: i64 = 86_400;

/// 按规则和域名游标采样，证书移除同样会解除到期状态
pub(super) async fn observe(state: &State, cursor: &mut Cursor, now: i64) -> Result<()> {
    let rules = cursor
        .rules(state, "public_domain_certificate_expiry")
        .await?;
    let mut remaining = BATCH;
    for rule in rules {
        let days = rule.policy.certificate_warning_days();
        let warning_at = now.saturating_add(i64::from(days) * DAY);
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
            let (title, body) =
                describe(domain.host.as_deref(), domain.expires_at, now, days, active);
            let mut observation =
                event_record(&rule, &domain.resource_id, active, now, title, title);
            observation.body = body;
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

fn describe(
    host: Option<&str>,
    expiry: Option<i64>,
    now: i64,
    days: u32,
    active: bool,
) -> (&'static str, String) {
    let (Some(host), Some(expiry)) = (host, expiry) else {
        return (
            "域名证书已移除",
            "证书已从域名配置中移除，本次到期告警已解除。".into(),
        );
    };
    if expiry <= now {
        let elapsed = duration(now.saturating_sub(expiry));
        return (
            "域名证书已过期",
            format!("{host} 的证书已过期 {elapsed}，请立即续签或更换。"),
        );
    }
    let remaining = duration(expiry.saturating_sub(now));
    if active {
        (
            "域名证书即将到期",
            format!("{host} 的证书剩余有效期为 {remaining}，已进入提前 {days} 天的预警期。"),
        )
    } else {
        (
            "域名证书有效期已恢复",
            format!("{host} 的证书剩余有效期为 {remaining}，已超过 {days} 天的预警期。"),
        )
    }
}

// 不足一天时保留小时或分钟，避免把临期证书误写成剩余零天。
fn duration(seconds: i64) -> String {
    let days = seconds / DAY;
    let hours = seconds % DAY / 3600;
    match (days, hours) {
        (0, 0) if seconds < 60 => "不足 1 分钟".into(),
        (0, 0) => format!("{} 分钟", seconds / 60),
        (0, _) => format!("{hours} 小时"),
        (_, 0) if seconds % DAY > 0 => format!("{days} 天多"),
        (_, 0) => format!("{days} 天"),
        _ => format!("{days} 天 {hours} 小时"),
    }
}
