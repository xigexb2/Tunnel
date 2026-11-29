//! 周期采样仅产生业务摘要，支持可重复推进的故障与恢复状态

use anyhow::Result;
use std::{collections::HashMap, time::Duration};
use tokio::time::{MissedTickBehavior, interval};
use tunnel_session::State;
use tunnel_storage::notifications::{AlertObservation, AlertRule};

const BATCH: i64 = 32;
const CERT_WARNING_SECS: i64 = 6 * 3600;

pub(super) async fn run(state: std::sync::Arc<State>) {
    let mut timer = interval(Duration::from_secs(5));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut devices = Cursor::default();
    let mut certificates = Cursor::default();
    let mut jobs = None;
    let mut gateway = [None, None];
    loop {
        timer.tick().await;
        let now = tunnel_pki::now();
        let (devices, certificates, jobs, gateway) = tokio::join!(
            observe_devices(&state, "device_offline", &mut devices, now),
            observe_devices(&state, "certificate_expiry", &mut certificates, now),
            observe_jobs(&state, &mut jobs, now),
            observe_gateway(&state, &mut gateway, now),
        );
        if devices.is_err() || certificates.is_err() || jobs.is_err() || gateway.is_err() {
            tracing::warn!("通知告警采样暂时不可用");
        }
    }
}

#[derive(Default)]
struct Cursor {
    after_rule: Option<String>,
    unfinished: Option<AlertRule>,
    device: Option<String>,
}

async fn observe_devices(state: &State, event: &str, cursor: &mut Cursor, now: i64) -> Result<()> {
    // 规则页和设备页都保存稳定游标，单轮采样最多处理固定数量的设备
    let rules = match cursor.unfinished.take() {
        Some(rule) => vec![rule],
        None => {
            state
                .db
                .notification_rules_for_kind(event, cursor.after_rule.as_deref(), BATCH)
                .await?
        }
    };
    if rules.is_empty() {
        *cursor = Cursor::default();
        return Ok(());
    }
    let mut remaining = BATCH;
    for rule in rules {
        cursor.unfinished = Some(rule.clone());
        let devices = state
            .db
            .notification_devices(
                &rule.owner,
                rule.resource.as_deref(),
                cursor.device.as_deref(),
                remaining,
            )
            .await?;
        let count = devices.len() as i64;
        for device in devices {
            let lease = state
                .db
                .notification_certificate_expiry(&rule.owner, &device.id)
                .await?;
            if let Some(expires) = lease {
                let (active, fault, recovery) = if event == "device_offline" {
                    (
                        !state.controls.lock().await.contains_key(&device.id),
                        "客户端离线",
                        "客户端恢复上线",
                    )
                } else {
                    (
                        expires.saturating_sub(now) <= CERT_WARNING_SECS,
                        "客户端证书即将到期",
                        "客户端证书恢复有效期",
                    )
                };
                state
                    .db
                    .observe_alert(
                        &rule,
                        &event_record(&rule, &device.id, active, now, fault, recovery),
                    )
                    .await?;
            }
            cursor.device = Some(device.id);
        }
        if count >= remaining {
            return Ok(());
        }
        cursor.after_rule = Some(rule.id);
        cursor.unfinished = None;
        cursor.device = None;
        remaining -= count;
    }
    Ok(())
}

async fn observe_jobs(state: &State, cursor: &mut Option<String>, now: i64) -> Result<()> {
    let rules = state
        .db
        .notification_rules_for_kind("job_failed", cursor.as_deref(), BATCH)
        .await?;
    if rules.is_empty() {
        *cursor = None;
        return Ok(());
    }
    let mut jobs = HashMap::new();
    for run in state.db.job_runs(100).await? {
        if matches!(run.status.as_str(), "failed" | "success" | "interrupted") {
            jobs.entry(run.job_id).or_insert(run.status != "success");
        }
    }
    for rule in rules {
        for (id, active) in &jobs {
            if rule.resource.as_ref().is_none_or(|resource| resource == id) {
                state
                    .db
                    .observe_alert(
                        &rule,
                        &event_record(&rule, id, *active, now, "定时任务执行失败", "定时任务恢复"),
                    )
                    .await?;
            }
        }
        *cursor = Some(rule.id);
    }
    Ok(())
}

async fn observe_gateway(state: &State, cursors: &mut [Option<String>; 2], now: i64) -> Result<()> {
    let Some((expiry, rotation_failed)) = state.db.gateway_leaf_health().await? else {
        return Ok(());
    };
    let events = [
        (
            "gateway_certificate_expiry",
            expiry.saturating_sub(now) <= CERT_WARNING_SECS,
            "网关证书即将到期",
            "网关证书恢复有效期",
        ),
        (
            "gateway_rotation_failed",
            rotation_failed,
            "网关证书轮换失败",
            "网关证书轮换恢复",
        ),
    ];
    for ((kind, active, fault, recovery), cursor) in events.into_iter().zip(cursors) {
        let rules = state
            .db
            .notification_rules_for_kind(kind, cursor.as_deref(), BATCH)
            .await?;
        if rules.is_empty() {
            *cursor = None;
        }
        for rule in rules {
            let observation = event_record(&rule, "gateway", active, now, fault, recovery);
            state.db.observe_alert(&rule, &observation).await?;
            *cursor = Some(rule.id);
        }
    }
    Ok(())
}

fn event_record(
    rule: &AlertRule,
    resource: &str,
    active: bool,
    now: i64,
    fault: &str,
    recovery: &str,
) -> AlertObservation {
    let title = if active { fault } else { recovery };
    AlertObservation {
        owner: rule.owner.clone(),
        resource: resource.to_owned(),
        event_type: rule.event_type.clone(),
        active,
        at: now,
        title: title.to_owned(),
        body: title.to_owned(),
    }
}
