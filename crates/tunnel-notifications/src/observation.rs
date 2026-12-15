//! 周期采样仅产生业务摘要，支持可重复推进的故障与恢复状态

use anyhow::Result;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::time::{MissedTickBehavior, interval};
use tunnel_gateway::{NativeIngress, PublicEndpoints};
use tunnel_protocol::control_auth::{HEARTBEAT_DEFAULT_SECS, heartbeat_timeout_secs};
use tunnel_session::{DevicePresence, State};
use tunnel_storage::notifications::{AlertObservation, AlertRule};

mod client_metrics;
mod domain_certificates;
mod flow_backlog;
mod job_events;
mod quota;
mod resources;
mod runtime;
mod target_health;

const BATCH: i64 = 32;
const CERT_WARNING_SECS: i64 = 6 * 3600;

/// 每轮并行推进各类告警，慢采样期间跳过错过的时点
pub(super) async fn run(
    state: Arc<State>,
    native: Arc<NativeIngress>,
    public: &PublicEndpoints,
    data: &Path,
) {
    let mut timer = interval(Duration::from_secs(5));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut devices = Cursor::default();
    let mut certificates = Cursor::default();
    let mut domain_certificates = Cursor::default();
    let mut mappings = Cursor::default();
    let mut xtcp = Cursor::default();
    let mut quotas = Cursor::default();
    let mut targets = Cursor::default();
    let mut public_targets = Cursor::default();
    let mut flow = None;
    let mut gateway = [None, None];
    let mut runtime = runtime::Windows::default();
    let mut clients = client_metrics::Windows::default();
    loop {
        timer.tick().await;
        let now = tunnel_pki::now();
        let (
            devices,
            certificates,
            domains,
            mappings,
            xtcp,
            quotas,
            targets,
            public_targets,
            flow,
            jobs,
            gateway,
            runtime,
            clients,
        ) = tokio::join!(
            observe_devices(&state, "device_offline", &mut devices, now),
            observe_devices(&state, "certificate_expiry", &mut certificates, now),
            domain_certificates::observe(&state, &mut domain_certificates, now),
            observe_mappings(&state, &native, &mut mappings, now),
            observe_xtcp(&state, &mut xtcp, now),
            quota::observe(&state, &mut quotas, now),
            target_health::Source::Native(&native).observe(&state, &mut targets, now),
            target_health::Source::Public(public).observe(&state, &mut public_targets, now),
            flow_backlog::observe(&state, &mut flow, now),
            job_events::observe(&state, now),
            observe_gateway(&state, &mut gateway, now),
            runtime.observe(&state, data, now),
            clients.observe(&state),
        );
        if devices.is_err()
            || certificates.is_err()
            || domains.is_err()
            || mappings.is_err()
            || xtcp.is_err()
            || quotas.is_err()
            || targets.is_err()
            || public_targets.is_err()
            || flow.is_err()
            || jobs.is_err()
            || gateway.is_err()
            || runtime.is_err()
            || clients.is_err()
        {
            tracing::warn!("通知告警采样暂时不可用");
        }
    }
}

#[derive(Default)]
/// 在规则和资源两个层级记录进度，失败后继续处理未完成的规则
struct Cursor {
    after_rule: Option<String>,
    unfinished: Option<AlertRule>,
    after_resource: Option<String>,
}

async fn observe_devices(state: &State, event: &str, cursor: &mut Cursor, now: i64) -> Result<()> {
    // 规则页和设备页都保存稳定游标，单轮采样最多处理固定数量的设备
    let resuming_rule = cursor.unfinished.is_some();
    let rules = cursor.rules(state, event).await?;
    let last_rule_page = !resuming_rule && rules.len() < BATCH as usize;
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
            if event == "device_offline" {
                observe_device_presence(state, &rule, &device.id, now).await?;
            } else if let Some(expires) = state
                .db
                .notification_certificate_expiry(&rule.owner, &device.id)
                .await?
            {
                let observation = event_record(
                    &rule,
                    &device.id,
                    expires.saturating_sub(now) <= CERT_WARNING_SECS,
                    now,
                    "客户端证书即将到期",
                    "客户端证书恢复有效期",
                );
                state.db.observe_alert(&rule, &observation).await?;
            }
            cursor.after_resource = Some(device.id);
        }
        if count >= remaining {
            return Ok(());
        }
        cursor.finish(rule);
        remaining -= count;
    }
    if last_rule_page {
        *cursor = Cursor::default();
    }
    Ok(())
}

async fn observe_device_presence(
    state: &State,
    rule: &AlertRule,
    device: &str,
    now: i64,
) -> Result<()> {
    let mut fallback = None;
    let (active, since) = match state.device_presence(device).await {
        DevicePresence::Connected(since) => (false, since),
        DevicePresence::Waiting => return Ok(()),
        DevicePresence::Disconnected(since) => (true, since),
        DevicePresence::Unobserved(since) => {
            // 只有已领证的原生设备可在冷启动时推断离线，兼容客户端以实际控制连接为准。
            if state
                .db
                .notification_certificate_expiry(&rule.owner, device)
                .await?
                .is_none()
            {
                return Ok(());
            }
            let wait = heartbeat_timeout_secs(HEARTBEAT_DEFAULT_SECS) as i64;
            let mut effective = rule.clone();
            effective.fire_after_secs = rule.fire_after_secs.saturating_add(wait);
            fallback = Some(effective);
            (true, since)
        }
    };
    let mut observation = event_record(rule, device, active, now, "客户端离线", "客户端恢复上线");
    // 存储按整秒记录，向后覆盖断点所在秒以隔离同秒的旧采样。
    observation.continuous_since = Some(since.saturating_add(1).min(now));
    observation.body = if observation.active {
        "设备控制通道在两个心跳周期内持续不可达，已确认离线。".to_owned()
    } else {
        format!(
            "认证控制连接已恢复，连续在线达到 {} 秒。",
            rule.recover_after_secs
        )
    };
    state
        .db
        .observe_alert(fallback.as_ref().unwrap_or(rule), &observation)
        .await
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
                observations.push((path, active, enabled == 1));
            }
            observations
        };
        let count = observations.len() as i64;
        for (path, active, enabled) in observations {
            let observation = event_record(
                &rule,
                &path,
                active,
                now,
                "原生映射未能发布监听",
                if enabled {
                    "原生映射已成功绑定监听端口。"
                } else {
                    "当前映射已不需要监听端口。"
                },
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
                observations.push((path, active, enabled == 1));
            }
            observations
        };
        let count = observations.len() as i64;
        for (path, active, enabled) in observations {
            if let Some(active) = active {
                let observation = event_record(
                    &rule,
                    &path,
                    active,
                    now,
                    "XTCP 直连失败，已切换中继",
                    if enabled {
                        "XTCP 直连已恢复。"
                    } else {
                        "当前映射已不再检测直连状态。"
                    },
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
        continuous_since: None,
        title: title.to_owned(),
        body: title.to_owned(),
    }
}
