//! 连接活动事件的有界持久化适配器。

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::sync::mpsc;
use tunnel_session::{ActivityEvent, ActivityPhase, ActivityRecorder, EndpointRouteMode};
use tunnel_storage::{
    Database, SecurityRule,
    activity::{ActivityCreate, ActivityFinish},
};

mod console;

const QUEUE_CAPACITY: usize = 4096;

/// 创建连接活动记录器并启动后台写入任务。
pub(super) fn database_recorder(db: Arc<Database>) -> Arc<dyn ActivityRecorder> {
    let (sender, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
    tokio::spawn(async move {
        let mut monitor = console::Monitor::default();
        while let Some(event) = receiver.recv().await {
            if let Err(error) = persist(&db, event, &mut monitor).await {
                tracing::warn!(target: "tunnel_audit::server", audit_event = "activity.persist", actor_type = "system", actor_id = "server", operation = "activity_log.write", status = "failed", outcome = "failure", error = %error);
            }
        }
    });
    Arc::new(Recorder { sender })
}

struct Recorder {
    sender: mpsc::Sender<ActivityEvent>,
}

impl ActivityRecorder for Recorder {
    fn record(&self, event: ActivityEvent) {
        if self.sender.try_send(event).is_err() {
            tracing::warn!(target: "tunnel_audit::server", audit_event = "activity.queue", actor_type = "system", actor_id = "server", operation = "activity_log.enqueue", status = "dropped", outcome = "failure", queue_capacity = QUEUE_CAPACITY);
        }
    }
}

async fn persist(
    db: &Database,
    event: ActivityEvent,
    monitor: &mut console::Monitor,
) -> anyhow::Result<()> {
    let id = event.id.to_string();
    match event.phase {
        ActivityPhase::Opened => {
            let group = db
                .activity_security_group(&event.owner, &event.path)
                .await?;
            let rule = load_rule(db, &event, group.as_ref()).await?;
            let mapping_label = load_mapping_label(db, &event).await?;
            let mut row = create(
                &event,
                "connecting",
                None,
                &mapping_label,
                group.as_ref(),
                rule.as_ref(),
            );
            monitor.open(db, &event, &mut row).await;
            db.insert_activity(&row).await?;
        }
        ActivityPhase::Established => {
            monitor.established(&event);
            let _ = db
                .establish_activity(&id, event.established_at_ms.unwrap_or(event.happened_at_ms))
                .await?;
        }
        ActivityPhase::RouteSelected => {
            // 只接受活动链路自身经过 Endpoint 身份校验后提交的路径确认，
            // 不根据入口编号或历史字段推断直连状态。
            monitor.route_selected(&event);
            if let Some(mode) = event.route_mode {
                let mode = match mode {
                    EndpointRouteMode::EndpointDirect => "endpoint_direct",
                    EndpointRouteMode::ServerRelay => "server_relay",
                };
                let _ = db.set_activity_route_mode(&id, mode).await?;
            }
        }
        ActivityPhase::Blocked => {
            let group = db
                .activity_security_group(&event.owner, &event.path)
                .await?;
            let rule = load_rule(db, &event, group.as_ref()).await?;
            let mapping_label = load_mapping_label(db, &event).await?;
            let mut row = create(
                &event,
                "blocked",
                None,
                &mapping_label,
                group.as_ref(),
                rule.as_ref(),
            );
            monitor.open(db, &event, &mut row).await;
            db.insert_activity(&row).await?;
            db.finish_activity(
                &id,
                ActivityFinish {
                    established_at: None,
                    disconnected_at: event.disconnected_at_ms.unwrap_or(event.happened_at_ms),
                    duration_ms: event.duration_ms.unwrap_or_default().min(i64::MAX as u64) as i64,
                    bytes_up: event.bytes_up.min(i64::MAX as u64) as i64,
                    bytes_down: event.bytes_down.min(i64::MAX as u64) as i64,
                    datagrams_up: event.datagrams_up.min(i64::MAX as u64) as i64,
                    datagrams_down: event.datagrams_down.min(i64::MAX as u64) as i64,
                },
                "blocked",
                event
                    .close_reason
                    .as_deref()
                    .unwrap_or("security_group_denied"),
            )
            .await?;
        }
        ActivityPhase::Closed => {
            monitor.close(&event);
            let _ = db
                .finish_activity(
                    &id,
                    ActivityFinish {
                        established_at: event.established_at_ms,
                        disconnected_at: event.disconnected_at_ms.unwrap_or(event.happened_at_ms),
                        duration_ms: event.duration_ms.unwrap_or_default().min(i64::MAX as u64)
                            as i64,
                        bytes_up: event.bytes_up.min(i64::MAX as u64) as i64,
                        bytes_down: event.bytes_down.min(i64::MAX as u64) as i64,
                        datagrams_up: event.datagrams_up.min(i64::MAX as u64) as i64,
                        datagrams_down: event.datagrams_down.min(i64::MAX as u64) as i64,
                    },
                    "closed",
                    event.close_reason.as_deref().unwrap_or("connection_closed"),
                )
                .await?;
        }
    }
    Ok(())
}

fn create(
    event: &ActivityEvent,
    status: &str,
    established_at: Option<i64>,
    mapping_label: &str,
    group: Option<&(String, String)>,
    rule: Option<&RuleData>,
) -> ActivityCreate {
    let (source_ip, source_port, source_address) = event
        .peer
        .map_or((String::new(), 0, String::new()), socket_parts);
    let security_action = event.security_action.as_deref().unwrap_or("allow");
    let attribution = source_ip
        .parse::<IpAddr>()
        .ok()
        .map(|ip| tunnel_geox::active_snapshot().ip_information(ip));
    let (ip_country, ip_isp, ip_asn) = attribution.map_or_else(
        || (String::new(), String::new(), String::new()),
        |info| {
            (
                info.country_name.or(info.country_code).unwrap_or_default(),
                info.organization.unwrap_or_default(),
                info.asn.map(|value| value.to_string()).unwrap_or_default(),
            )
        },
    );
    let (security_rule_index, security_rule_cidr) =
        event
            .security_rule
            .as_deref()
            .map_or((-1, String::new()), |rule| {
                rule.strip_prefix("index:")
                    .and_then(|value| value.parse().ok())
                    .map_or((-1, rule.to_owned()), |index| (index, String::new()))
            });
    let security_rule_index = rule.map_or(security_rule_index, |value| value.index);
    let security_rule_cidr = rule.map_or(security_rule_cidr, |value| value.cidr.clone());
    ActivityCreate {
        id: event.id.to_string(),
        owner: event.owner.clone(),
        mapping_path: event.path.clone(),
        mapping_label: mapping_label.to_owned(),
        mapping_kind: format!("{:?}", event.kind).to_ascii_lowercase(),
        transport: event.transport.map_or_else(String::new, |value| {
            format!("{value:?}").to_ascii_lowercase()
        }),
        public_route: if event.public_route {
            "public"
        } else {
            "native"
        }
        .to_owned(),
        endpoint_id: event.endpoint_id.clone().unwrap_or_default(),
        endpoint_label: String::new(),
        endpoint_path: event.endpoint_path.clone().unwrap_or_default(),
        route_mode: event
            .route_mode
            .map_or_else(String::new, |mode| match mode {
                EndpointRouteMode::EndpointDirect => "endpoint_direct".to_owned(),
                EndpointRouteMode::ServerRelay => "server_relay".to_owned(),
            }),
        provider: event.provider.clone().unwrap_or_default(),
        provider_label: String::new(),
        visitor: event.visitor.clone().unwrap_or_default(),
        visitor_label: String::new(),
        target: event.target.clone().unwrap_or_default(),
        source_ip,
        source_port,
        source_address,
        ip_country,
        ip_region: String::new(),
        ip_isp,
        ip_asn,
        security_group_id: group.map_or_else(String::new, |value| value.0.clone()),
        security_group_name: group.map_or_else(String::new, |value| value.1.clone()),
        security_action: security_action.to_owned(),
        security_rule_index,
        security_rule_cidr,
        security_rule_action: rule
            .map_or_else(|| security_action.to_owned(), |value| value.action.clone()),
        security_protocol: rule.map_or_else(String::new, |value| value.protocol.clone()),
        security_port_start: rule.map_or(0, |value| value.port_start),
        security_port_end: rule.map_or(0, |value| value.port_end),
        started_at: event.started_at_ms,
        established_at: established_at.or(event.established_at_ms),
        status: status.to_owned(),
    }
}

/// 在连接活动创建时读取穿透业务名称，保存为历史快照。
async fn load_mapping_label(db: &Database, event: &ActivityEvent) -> anyhow::Result<String> {
    if event.public_route {
        if let Some(id) = event.path.strip_prefix("/_xigexb/public/") {
            return Ok(db
                .public_route(&event.owner, id)
                .await?
                .map(|route| route.config.label)
                .unwrap_or_default());
        }
    }
    Ok(db
        .mapping(&event.owner, &event.path)
        .await?
        .map(|mapping| mapping.label)
        .unwrap_or_default())
}

struct RuleData {
    index: i64,
    cidr: String,
    action: String,
    protocol: String,
    port_start: i64,
    port_end: i64,
}

async fn load_rule(
    db: &Database,
    event: &ActivityEvent,
    group: Option<&(String, String)>,
) -> anyhow::Result<Option<RuleData>> {
    let Some(index) = event
        .security_rule
        .as_deref()
        .and_then(|value| value.strip_prefix("index:"))
        .and_then(|value| value.parse::<usize>().ok())
    else {
        return Ok(None);
    };
    let Some((group_id, _)) = group else {
        return Ok(None);
    };
    let Some(group) = db.security_group(&event.owner, group_id).await? else {
        return Ok(None);
    };
    let Some(rule) = group.config.rules.get(index) else {
        return Ok(None);
    };
    Ok(Some(rule_data(index, rule)))
}

fn rule_data(index: usize, rule: &SecurityRule) -> RuleData {
    RuleData {
        index: index.min(i64::MAX as usize) as i64,
        cidr: rule.cidr.clone(),
        action: format!("{:?}", rule.action).to_ascii_lowercase(),
        protocol: rule.protocol.map_or_else(String::new, |value| {
            format!("{value:?}").to_ascii_lowercase()
        }),
        port_start: rule.port_start.map_or(0, i64::from),
        port_end: rule.port_end.map_or(0, i64::from),
    }
}

fn socket_parts(peer: SocketAddr) -> (String, i64, String) {
    (
        peer.ip().to_string(),
        i64::from(peer.port()),
        peer.to_string(),
    )
}
