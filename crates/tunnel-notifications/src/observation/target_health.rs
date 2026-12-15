//! 消费已发布的健康快照，不增加探测请求。单个目标达到阈值触发，全部通过后恢复。

use super::{BATCH, Cursor, event_record};
use anyhow::Result;
use tunnel_gateway::{HealthSnapshot, NativeIngress, PublicEndpoints};
use tunnel_session::State;
use tunnel_storage::{
    PublicHealthKind, PublicKind, PublicRouteConfig, PublicSocketProtocol,
    notifications::{AlertRule, NativeHealthRoute},
};

pub(super) enum Source<'a> {
    Native(&'a NativeIngress),
    Public(&'a PublicEndpoints),
}

struct Outcome {
    active: bool,
    summary: String,
}

type Samples = Vec<(String, Option<Outcome>)>;

impl Source<'_> {
    pub(super) async fn observe(self, state: &State, cursor: &mut Cursor, now: i64) -> Result<()> {
        let event = match self {
            Self::Native(_) => "native_target_unhealthy",
            Self::Public(_) => "public_target_unhealthy",
        };
        let rules = cursor.rules(state, event).await?;
        let mut remaining = BATCH;
        for rule in rules {
            cursor.unfinished = Some(rule.clone());
            let after = cursor.after_resource.as_deref();
            let observations = {
                // 配置与快照遵循同一读锁，投递事务在锁外推进。
                let _guard = state.mapping_gate.read().await;
                match self {
                    Self::Native(native) => {
                        let rows = state
                            .db
                            .notification_native_health_routes(&rule, after, remaining)
                            .await?;
                        let mut samples = Vec::with_capacity(rows.len());
                        for row in rows {
                            let sample = native_sample(native, &rule.owner, &row).await;
                            samples.push((row.path, sample));
                        }
                        samples
                    }
                    Self::Public(public) => {
                        public_samples(state, public, &rule, after, remaining).await?
                    }
                }
            };
            let count = observations.len() as i64;
            for (key, sample) in observations {
                if let Some(sample) = sample {
                    let mut observation = event_record(
                        &rule,
                        &key,
                        sample.active,
                        now,
                        "目标服务不可用",
                        "目标健康告警已解除",
                    );
                    observation.body = sample.summary;
                    state.db.observe_alert(&rule, &observation).await?;
                }
                cursor.after_resource = Some(key);
            }
            if count >= remaining {
                return Ok(());
            }
            cursor.finish(rule);
            remaining -= count;
        }
        Ok(())
    }
}

fn stopped(reason: &str) -> Option<Outcome> {
    Some(Outcome {
        active: false,
        summary: reason.to_owned(),
    })
}

async fn native_sample(
    native: &NativeIngress,
    owner: &str,
    row: &NativeHealthRoute,
) -> Option<Outcome> {
    let Some(entry) = row.protocol.as_deref() else {
        return stopped("原生映射已删除，停止监控目标。");
    };
    if !row.enabled {
        return stopped("原生映射已停用，停止监控目标。");
    }
    let Some(check) = row.check.as_ref() else {
        return stopped("原生映射已关闭健康检查。");
    };
    let members = native.backend_health(owner, &row.path).await;
    describe(
        &entry.to_ascii_uppercase(),
        check.kind,
        check.recovery_threshold,
        &members,
        row.targets.iter().map(String::as_str),
    )
}

async fn public_samples(
    state: &State,
    public: &PublicEndpoints,
    rule: &AlertRule,
    after: Option<&str>,
    limit: i64,
) -> Result<Samples> {
    let rows = state
        .db
        .notification_public_health_routes(rule, after, limit)
        .await?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let permitted = state.db.permitted_public_route_ids(&rule.owner).await?;
    let mut samples = Vec::with_capacity(rows.len());
    for (key, route, unresolved) in rows {
        let sample = match route {
            // 未启用探测且没有待解除告警时，推进游标但不申请写事务。
            Some(route)
                if !unresolved
                    && (!route.config.enabled || route.config.health_check.is_none()) =>
            {
                None
            }
            None => stopped("业务路由已删除，停止监控目标。"),
            Some(route) if !route.config.enabled => stopped("业务路由已停用，停止监控目标。"),
            Some(route) => match &route.config.health_check {
                None => stopped("业务路由已关闭健康检查。"),
                Some(_) if !permitted.contains(&key) || !public.listens_route(&route.config) => {
                    None
                }
                Some(check) => describe(
                    &public_protocol(&route.config),
                    check.kind,
                    check.recovery_threshold,
                    &public.member_health(&route),
                    route.config.members().map(|(_, target)| target),
                ),
            },
        };
        samples.push((key, sample.filter(|outcome| unresolved || outcome.active)));
    }
    Ok(samples)
}

fn public_protocol(config: &PublicRouteConfig) -> String {
    match config.kind {
        PublicKind::Http if config.web_tls => "HTTPS".into(),
        PublicKind::Ws | PublicKind::Wss => {
            let entry = config.kind.name().to_uppercase();
            let tcp = config
                .targets
                .iter()
                .any(|m| m.protocol == PublicSocketProtocol::Tcp);
            let udp = config
                .targets
                .iter()
                .any(|m| m.protocol == PublicSocketProtocol::Udp);
            let target = match (tcp, udp) {
                (true, true) => "TCP/UDP",
                (_, true) => "UDP",
                _ => "TCP",
            };
            format!("{entry} → {target}")
        }
        kind => kind.name().to_uppercase(),
    }
}

fn probe_name(kind: PublicHealthKind) -> &'static str {
    match kind {
        PublicHealthKind::Tcp => "TCP",
        PublicHealthKind::Udp => "UDP",
        PublicHealthKind::Http => "HTTP",
        PublicHealthKind::Https => "HTTPS",
        PublicHealthKind::Ws => "WS",
        PublicHealthKind::Wss => "WSS",
        PublicHealthKind::Tls => "TLS",
    }
}

fn reason(snapshot: &HealthSnapshot) -> &'static str {
    match snapshot.reason {
        Some("timeout") => "探测超时",
        Some("backend_connection_failed") => "连接失败",
        Some("invalid_http_response") => "HTTP 响应格式无效",
        Some("unexpected_http_status") => "状态码不符合预期",
        Some("tls_handshake_failed") => "TLS 握手失败",
        Some("invalid_websocket_upgrade") => "WebSocket 升级失败",
        Some("udp_response_mismatch") => "UDP 回包不符合预期",
        Some("response_too_slow") => "响应耗时超限",
        Some("body_mismatch") => "响应正文缺少预期内容",
        Some("body_forbidden") => "响应正文包含禁止内容",
        Some("body_too_large") => "响应正文超出检查上限",
        Some("invalid_http_body") => "HTTP 响应正文格式无效",
        Some("unsupported_content_encoding") => "不支持该响应内容编码",
        _ => "健康检查失败",
    }
}

// 仅使用快照中的观测值与恢复计数，不复制实际正文、匹配条件或探测请求头。
fn diagnostic(snapshot: &HealthSnapshot, recovery_threshold: u16) -> String {
    let mut parts = Vec::with_capacity(3);
    if let Some(code) = snapshot.http_status {
        parts.push(format!("HTTP {code}"));
    }
    if let Some(ms) = snapshot.latency_ms {
        parts.push(format!("耗时 {ms} ms"));
    }
    parts.push(match (snapshot.status, snapshot.reason) {
        ("healthy", _) => "已通过".to_owned(),
        (_, Some("recovering")) => format!(
            "恢复确认中，连续成功 {}/{recovery_threshold} 次",
            snapshot.consecutive_successes
        ),
        _ if snapshot.consecutive_failures > 0 => format!(
            "{}，连续失败 {} 次",
            reason(snapshot),
            snapshot.consecutive_failures
        ),
        _ => reason(snapshot).to_owned(),
    });
    parts.join("，")
}

fn describe<'a>(
    entry: &str,
    kind: PublicHealthKind,
    recovery_threshold: u16,
    snapshots: &[HealthSnapshot],
    targets: impl Iterator<Item = &'a str>,
) -> Option<Outcome> {
    let failed = snapshots.iter().filter(|m| m.status == "unhealthy").count();
    let active = failed > 0;
    if snapshots.is_empty() || (!active && !snapshots.iter().all(|m| m.status == "healthy")) {
        return None;
    }
    let mut details = Vec::new();
    for (snapshot, target) in snapshots.iter().zip(targets) {
        if active && snapshot.status != "unhealthy" {
            continue;
        }
        let detail = diagnostic(snapshot, recovery_threshold);
        let short = if target.len() > 180 {
            format!("{}…", &target[..target.floor_char_boundary(177)])
        } else {
            target.to_owned()
        };
        details.push(format!("{short}（{detail}）"));
    }
    let count = snapshots.len();
    let state = if active {
        format!("{failed}/{count} 个目标未通过检查")
    } else {
        format!("{count} 个目标均已通过检查")
    };
    let summary = format!(
        "{entry} 入口 · {} 探测 · {state}\n{}",
        probe_name(kind),
        details.join("\n")
    );
    Some(Outcome { active, summary })
}
