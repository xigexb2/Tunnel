//! 复用活动队列解析展示名称，日志查询与格式化不阻塞转发路径。

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tunnel_session::{ActivityEvent, ActivityPhase};
use tunnel_storage::{Database, SERVER_PROVIDER, activity::ActivityCreate};
use uuid::Uuid;

/// 连接只在开始至建立之间保存名称快照。关闭事件也负责回收建立失败的条目。
#[derive(Default)]
pub(super) struct Monitor {
    labels: HashMap<(String, String), (Instant, String)>,
    pending: HashMap<Uuid, (String, String)>,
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
        let blocked = event.phase == ActivityPhase::Blocked;
        let action = if blocked { "拦截" } else { "接入" };
        tracing::info!(target: "tunnel_console::gateway", runtime_event = "console.step",
            connection = %event.id, peer = %row.source_address, business = %business,
            client = %client, visitor = %visitor, protocol = %row.mapping_kind, action,
            "穿透业务连接");
        if !blocked && self.pending.len() < 8192 {
            self.pending.insert(event.id, (business, client));
        }
    }

    pub fn established(&mut self, event: &ActivityEvent) {
        let (business, client) = self.pending.remove(&event.id).unwrap_or_else(|| {
            (
                String::new(),
                safe(event.provider.as_deref().unwrap_or_default()),
            )
        });
        tracing::info!(target: "tunnel_console::gateway", runtime_event = "console.step",
            connection = %event.id, peer = %event.peer.map(|peer| peer.to_string()).unwrap_or_default(),
            business = %business, client = %client, protocol = ?event.kind, "穿透业务连接已建立");
    }

    pub fn close(&mut self, event: &ActivityEvent) {
        self.pending.remove(&event.id);
        tracing::info!(target: "tunnel_console::gateway", runtime_event = "console.step",
            connection = %event.id, elapsed_ms = event.duration_ms.unwrap_or_default(),
            bytes_up = event.bytes_up, bytes_down = event.bytes_down, "穿透业务连接已关闭");
    }
}
