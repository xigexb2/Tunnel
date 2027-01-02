//! 连接活动日志的控制台结构化审计输出。

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tunnel_session::{ActivityEvent, ActivityPhase};
use tunnel_storage::{Database, SERVER_PROVIDER, activity::ActivityCreate};
use uuid::Uuid;

/// 连接只在开始至关闭之间保存名称和位置快照，避免关闭事件缺少业务上下文。
#[derive(Clone)]
struct ConnectionContext {
    business: String,
    client: String,
    visitor: String,
    source_ip: String,
    source_port: i64,
    source_address: String,
    mapping_path: String,
    protocol: String,
}

/// 连接名称短期缓存和未关闭连接上下文。
#[derive(Default)]
pub(super) struct Monitor {
    labels: HashMap<(String, String), (Instant, String)>,
    pending: HashMap<Uuid, ConnectionContext>,
}

fn safe(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

fn display(label: &str, fallback: &str) -> String {
    if label.is_empty() {
        safe(fallback)
    } else {
        safe(label)
    }
}

impl Monitor {
    async fn name(&mut self, db: &Database, owner: &str, id: &str) -> String {
        if id.is_empty() {
            return String::new();
        }
        if id == SERVER_PROVIDER {
            return "服务器直连".into();
        }
        let key = (owner.to_owned(), id.to_owned());
        if let Some((at, label)) = self.labels.get(&key)
            && at.elapsed() < Duration::from_secs(10)
        {
            return label.clone();
        }
        let Ok(Some(name)) = db.activity_client_name(owner, id).await else {
            return String::new();
        };
        if self.labels.len() >= 2048 {
            self.labels
                .retain(|_, (at, _)| at.elapsed() < Duration::from_secs(10));
        }
        if self.labels.len() < 2048 {
            self.labels.insert(key, (Instant::now(), name.clone()));
        }
        name
    }

    pub async fn open(&mut self, db: &Database, event: &ActivityEvent, row: &mut ActivityCreate) {
        row.provider_label = self.name(db, &row.owner, &row.provider).await;
        row.visitor_label = self.name(db, &row.owner, &row.visitor).await;
        let business = display(&row.mapping_label, "未命名业务");
        let client = display(&row.provider_label, &row.provider);
        let visitor = display(&row.visitor_label, &row.visitor);
        let protocol = row.mapping_kind.clone();
        let allowed = event.phase != ActivityPhase::Blocked;
        tracing::info!(target: "tunnel_audit::gateway",
            audit_event = "tunnel.connection", connection_id = %event.id,
            actor_type = "visitor", actor_id = %visitor, client_id = %client,
            source_ip = %row.source_ip, source_port = row.source_port, source_address = %row.source_address,
            resource_type = "mapping", resource_name = %business, mapping_path = %row.mapping_path,
            protocol = %protocol, operation = "tunnel.connect", phase = "opened",
            status = if allowed { "accepted" } else { "blocked" },
            outcome = if allowed { "allow" } else { "deny" },
            security_action = %event.security_action.as_deref().unwrap_or("allow"),
            close_reason = event.close_reason.as_deref().unwrap_or(""));
        if allowed && self.pending.len() < 8192 {
            self.pending.insert(
                event.id,
                ConnectionContext {
                    business,
                    client,
                    visitor,
                    source_ip: row.source_ip.clone(),
                    source_port: row.source_port,
                    source_address: row.source_address.clone(),
                    mapping_path: row.mapping_path.clone(),
                    protocol,
                },
            );
        }
    }

    pub fn established(&mut self, event: &ActivityEvent) {
        let context = self.pending.get(&event.id);
        let peer = event.peer;
        let actor_id = context.map_or_else(
            || safe(event.visitor.as_deref().unwrap_or("")),
            |v| v.visitor.clone(),
        );
        let client_id = context.map_or_else(
            || safe(event.provider.as_deref().unwrap_or("")),
            |v| v.client.clone(),
        );
        let source_ip = context.map_or_else(
            || peer.map_or_else(String::new, |p| p.ip().to_string()),
            |v| v.source_ip.clone(),
        );
        let source_port = context.map_or(0, |v| v.source_port);
        let source_address = context.map_or_else(
            || peer.map_or_else(String::new, |p| p.to_string()),
            |v| v.source_address.clone(),
        );
        let resource_name = context.map_or_else(String::new, |v| v.business.clone());
        let mapping_path = context.map_or_else(|| safe(&event.path), |v| v.mapping_path.clone());
        let protocol = context.map_or_else(
            || format!("{:?}", event.kind).to_ascii_lowercase(),
            |v| v.protocol.clone(),
        );
        tracing::info!(target: "tunnel_audit::gateway",
            audit_event = "tunnel.connection", connection_id = %event.id,
            actor_type = "visitor", actor_id = %actor_id, client_id = %client_id,
            source_ip = %source_ip, source_port, source_address = %source_address,
            resource_type = "mapping", resource_name = %resource_name, mapping_path = %mapping_path,
            protocol = %protocol, operation = "tunnel.connect", phase = "established",
            status = "success", outcome = "allow");
    }

    /// 记录数据面确认的 Endpoint 路径，便于区分直连和服务端中继。
    pub fn route_selected(&mut self, event: &ActivityEvent) {
        let mode = event.route_mode.map_or("unreported", |value| match value {
            tunnel_session::EndpointRouteMode::EndpointDirect => "endpoint_direct",
            tunnel_session::EndpointRouteMode::ServerRelay => "server_relay",
        });
        tracing::info!(target: "tunnel_audit::gateway",
            audit_event = "tunnel.route", connection_id = %event.id,
            actor_type = "client", actor_id = %event.visitor.as_deref().unwrap_or(""),
            client_id = %event.provider.as_deref().unwrap_or(""),
            endpoint_id = %event.endpoint_id.as_deref().unwrap_or(""),
            endpoint_path = %event.endpoint_path.as_deref().unwrap_or(""),
            mapping_path = %event.path, operation = "tunnel.route.select",
            route_mode = %mode, status = "selected", outcome = "success");
    }

    pub fn close(&mut self, event: &ActivityEvent) {
        let context = self.pending.remove(&event.id);
        let peer = event.peer;
        let actor_id = context.as_ref().map_or_else(
            || safe(event.visitor.as_deref().unwrap_or("")),
            |v| v.visitor.clone(),
        );
        let client_id = context.as_ref().map_or_else(
            || safe(event.provider.as_deref().unwrap_or("")),
            |v| v.client.clone(),
        );
        let source_ip = context.as_ref().map_or_else(
            || peer.map_or_else(String::new, |p| p.ip().to_string()),
            |v| v.source_ip.clone(),
        );
        let source_port = context.as_ref().map_or(0, |v| v.source_port);
        let source_address = context.as_ref().map_or_else(
            || peer.map_or_else(String::new, |p| p.to_string()),
            |v| v.source_address.clone(),
        );
        let resource_name = context
            .as_ref()
            .map_or_else(String::new, |v| v.business.clone());
        let mapping_path = context
            .as_ref()
            .map_or_else(|| safe(&event.path), |v| v.mapping_path.clone());
        let protocol = context.as_ref().map_or_else(
            || format!("{:?}", event.kind).to_ascii_lowercase(),
            |v| v.protocol.clone(),
        );
        tracing::info!(target: "tunnel_audit::gateway",
            audit_event = "tunnel.connection", connection_id = %event.id,
            actor_type = "visitor", actor_id = %actor_id, client_id = %client_id,
            source_ip = %source_ip, source_port, source_address = %source_address,
            resource_type = "mapping", resource_name = %resource_name, mapping_path = %mapping_path,
            protocol = %protocol, operation = "tunnel.connect", phase = "closed",
            status = "closed", outcome = "complete", duration_ms = event.duration_ms.unwrap_or_default(),
            bytes_up = event.bytes_up, bytes_down = event.bytes_down,
            close_reason = event.close_reason.as_deref().unwrap_or("connection_closed"));
    }
}
