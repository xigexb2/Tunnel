//! 周期采样仅产生业务摘要，支持可重复推进的故障与恢复状态

use anyhow::Result;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::time::{MissedTickBehavior, interval};
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::notifications::{AlertObservation, AlertRule};

mod flow_backlog;
mod native_health;
mod quota;
mod runtime;

const BATCH: i64 = 32;
const CERT_WARNING_SECS: i64 = 6 * 3600;

pub(super) async fn run(state: Arc<State>, native: Arc<NativeIngress>) {
    let mut timer = interval(Duration::from_secs(5));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut devices = Cursor::default();
    let mut certificates = Cursor::default();
    let mut mappings = Cursor::default();
    let mut xtcp = Cursor::default();
    let mut quotas = Cursor::default();
    let mut targets = Cursor::default();
    let mut flow = None;
    let mut jobs = None;
    let mut gateway = [None, None];
    let mut runtime = runtime::Windows::default();
    loop {
        timer.tick().await;
        let now = tunnel_pki::now();
        let (devices, certificates, mappings, xtcp, quotas, targets, flow, jobs, gateway, runtime) = tokio::join!(
            observe_devices(&state, "device_offline", &mut devices, now),
            observe_devices(&state, "certificate_expiry", &mut certificates, now),
            observe_mappings(&state, &native, &mut mappings, now),
            observe_xtcp(&state, &mut xtcp, now),
            quota::observe(&state, &mut quotas, now),
            native_health::observe(&state, &native, &mut targets, now),
            flow_backlog::observe(&state, &mut flow, now),
            observe_jobs(&state, &mut jobs, now),
            observe_gateway(&state, &mut gateway, now),
            runtime.observe(&state, now),
        );
        if devices.is_err()
            || certificates.is_err()
            || mappings.is_err()
            || xtcp.is_err()
            || quotas.is_err()
            || targets.is_err()
            || flow.is_err()
            || jobs.is_err()
            || gateway.is_err()
            || runtime.is_err()
        {
            tracing::warn!("通知告警采样暂时不可用");
        }
    }
}

#[derive(Default)]
struct Cursor {
    after_rule: Option<String>,
    unfinished: Option<AlertRule>,
    after_resource: Option<String>,
}

async fn observe_devices(state: &State, event: &str, cursor: &mut Cursor, now: i64) -> Result<()> {
    // 规则页和设备页都保存稳定游标，单轮采样最多处理固定数量的设备
    let rules = cursor.rules(state, event).await?;
    let mut remaining = BATCH;
    for rule in rules {
        cursor.unfinished = Some(rule.clone());
        let devices = state
            .db
            .notification_devices(
                &rule.owner,
                rule.resource.as_deref(),
                cursor.after_resource.as_deref(),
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
            cursor.after_resource = Some(device.id);
        }
        if count >= remaining {
            return Ok(());
        }
        cursor.finish(rule);
        remaining -= count;
    }
    Ok(())
}

impl Cursor {
    async fn rules(&mut self, state: &State, event: &str) -> Result<Vec<AlertRule>> {
        let rules = match &self.unfinished {
            Some(rule) => vec![rule.clone()],
            None => {
                state
                    .db
                    .notification_rules_for_kind(event, self.after_rule.as_deref(), BATCH)
                    .await?
            }
        };
        if rules.is_empty() {
            *self = Self::default();
        }
        Ok(rules)
    }

    fn finish(&mut self, rule: AlertRule) {
        self.after_rule = Some(rule.id);
        self.unfinished = None;
        self.after_resource = None;
    }
}

async fn observe_mappings(
    state: &State,
    native: &NativeIngress,
    cursor: &mut Cursor,
    now: i64,
) -> Result<()> {
    let rules = cursor.rules(state, "mapping_apply_failed").await?;
    let mut remaining = BATCH;
    for rule in rules {
        cursor.unfinished = Some(rule.clone());
        let observations = {
            // 持有同一个读锁查询期望配置和监听快照，释放后再推进告警事务
            let _guard = state.mapping_gate.read().await;
            let rows = state
                .db
                .notification_native_routes(&rule, cursor.after_resource.as_deref(), remaining)
                .await?;
            let mut observations = Vec::with_capacity(rows.len());
            for (path, enabled) in rows {
                let active = enabled == 1 && !native.listening(&rule.owner, &path).await;
                observations.push((path, active));
            }
            observations
        };
        let count = observations.len() as i64;
        for (path, active) in observations {
            let observation = event_record(
                &rule,
                &path,
                active,
                now,
                "原生映射未能发布监听",
                "原生映射监听故障已解除",
            );
            state.db.observe_alert(&rule, &observation).await?;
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

async fn observe_xtcp(state: &State, cursor: &mut Cursor, now: i64) -> Result<()> {
    let rules = cursor.rules(state, "p2p_fallback").await?;
    let mut remaining = BATCH;
    for rule in rules {
        cursor.unfinished = Some(rule.clone());
        let observations = {
            let _guard = state.mapping_gate.read().await;
            let rows = state
                .db
                .notification_xtcp_routes(&rule, cursor.after_resource.as_deref(), remaining)
                .await?;
            let mut observations = Vec::with_capacity(rows.len());
            for (path, enabled) in rows {
                let active = if enabled == 1 {
                    state.p2p_fallback_health(&rule.owner, &path).await
                } else {
                    Some(false)
                };
                observations.push((path, active));
            }
            observations
        };
        let count = observations.len() as i64;
        for (path, active) in observations {
            if let Some(active) = active {
                let observation = event_record(
                    &rule,
                    &path,
                    active,
                    now,
                    "XTCP 直连失败，已切换中继",
                    "XTCP 回落告警已解除",
                );
                state.db.observe_alert(&rule, &observation).await?;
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
