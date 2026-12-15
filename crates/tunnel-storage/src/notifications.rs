//! 通知渠道、告警观察与带租约的投递仓储

mod alert_history;
mod alerts;
mod backlog;
mod catalog;
mod cipher;
mod delivery;
mod delivery_history;
pub use delivery_history::DeliveryHistoryFilter;
mod delivery_cleanup;
mod health;
mod job_events;
pub(crate) mod native;
mod observation;
mod resource_names;
pub use observation::{NativeHealthRoute, QuotaObservation};
mod policy;
mod queue;
mod rewrap;
mod schema;
mod templates;

pub(crate) use alert_history::SCHEMA as ALERT_HISTORY_SCHEMA;
pub use alert_history::{AlertHistoryEvent, AlertHistoryFilter};
pub use backlog::NotificationBacklog;
pub use cipher::NotificationCipher;
pub(crate) use job_events::SCHEMA as JOB_EVENT_SCHEMA;
pub use policy::{AlertGroup, MetricThreshold, QuietHours, RulePolicy};
pub use rewrap::{RewrapBatch, RewrapValidation};
pub(crate) use schema::RULE_POLICY_SCHEMA;
pub(super) use schema::SCHEMA;
pub use templates::ChannelTemplate;
pub(crate) use templates::SCHEMA as TEMPLATE_SCHEMA;

use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::{Result, ensure};
use native::native_rows;
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};

const MAX_CHANNELS: i64 = 32;
const MAX_RULES: i64 = 100;
const MAX_CHANNELS_PER_RULE: usize = 8;
const MAX_DELIVERIES: i64 = 20_000;
const MAX_ACTIVE_DELIVERIES: i64 = 2_000;
const MAX_OWNER_DELIVERIES: i64 = 250;
const MAX_DELIVERY_MESSAGE_BYTES: usize = 10 * 1024;
const MAX_ATTEMPTS: i64 = 6;
const DELIVERY_TTL: i64 = 3600;
const RETENTION_SECS: i64 = 30 * 86_400;

/// 通知写入错误，区分资源缺失、并发冲突和配置约束未满足
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationStoreError {
    NotFound,
    Conflict,
    Capacity,
    RateLimited,
    Invalid,
}

impl fmt::Display for NotificationStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "通知资源不存在",
            Self::Conflict => "通知资源已变更或仍被引用",
            Self::Capacity => "通知存储容量已满",
            Self::RateLimited => "通知操作过于频繁",
            Self::Invalid => "通知参数无效",
        })
    }
}

impl Error for NotificationStoreError {}

/// 完整渠道配置仅供服务层解密，不实现调试或网络序列化。
pub struct NotificationChannel {
    pub owner: String,
    pub id: String,
    pub name: String,
    pub kind: String,
    pub sealed_config: String,
    pub enabled: i64,
    pub revision: i64,
}

native_rows!(NotificationChannel {
    owner: text,
    id: text,
    name: text,
    kind: text,
    sealed_config: text,
    enabled: integer,
    revision: integer,
});

/// 告警规则配置，保存账号作用域、触发条件及关联渠道
#[derive(Clone, Serialize)]
pub struct AlertRule {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub event_type: String,
    pub severity: String,
    pub resource: Option<String>,
    /// 仅用于展示，规则匹配仍使用原始资源键。
    pub resource_name: Option<String>,
    pub channel_ids: Vec<String>,
    pub enabled: i64,
    pub fire_after_secs: i64,
    pub recover_after_secs: i64,
    pub mute_until: i64,
    pub revision: i64,
    pub policy: RulePolicy,
}

impl AlertRule {
    /// 按给定时间检查临时静默或周期静默是否生效
    pub fn muted_at(&self, at: i64) -> bool {
        at < self.mute_until || self.policy.in_quiet_hours(at)
    }
}

/// 一次指标观测及规则判断所需的资源、时间与测量数据
pub struct AlertObservation {
    pub owner: String,
    pub resource: String,
    pub event_type: String,
    pub active: bool,
    /// 观测时间以 UTC 秒计。
    pub at: i64,
    /// 已知观测中断后的连续证据起点，取 UTC 秒。
    pub continuous_since: Option<i64>,
    pub title: String,
    pub body: String,
}

/// 规则与资源对应的持久告警实例，记录当前状态和时间
#[derive(Serialize)]
pub struct AlertInstance {
    pub id: String,
    pub owner: String,
    pub rule_id: String,
    pub resource: String,
    pub resource_name: Option<String>,
    pub event_type: String,
    pub severity: String,
    pub status: String,
    pub revision: i64,
    pub last_observed_at: i64,
    pub changed_at: i64,
    pub suppressed: i64,
}

native_rows!(AlertInstance {
    id: text,
    owner: text,
    rule_id: text,
    resource: text,
    resource_name: derived,
    event_type: text,
    severity: text,
    status: text,
    revision: integer,
    last_observed_at: integer,
    changed_at: integer,
    suppressed: integer,
});

/// 通知投递的持久状态和下一次尝试条件
#[derive(Serialize)]
pub struct NotificationDelivery {
    pub id: String,
    pub owner: String,
    pub channel_id: String,
    pub channel_name: String,
    pub alert_id: Option<String>,
    pub event_type: String,
    pub severity: String,
    pub status: String,
    pub source: String,
    pub attempts: i64,
    pub max_attempts: i64,
    pub created_at: i64,
    pub next_at: i64,
    pub expires_at: i64,
    pub finished_at: Option<i64>,
    pub elapsed_ms: Option<i64>,
    pub result_code: Option<String>,
    pub parent_id: Option<String>,
}

native_rows!(NotificationDelivery {
    id: text,
    owner: text,
    channel_id: text,
    channel_name: text,
    alert_id: text,
    event_type: text,
    severity: text,
    status: text,
    source: text,
    attempts: integer,
    max_attempts: integer,
    created_at: integer,
    next_at: integer,
    expires_at: integer,
    finished_at: integer,
    elapsed_ms: integer,
    result_code: text,
    parent_id: text,
});

/// 供投递执行器渲染的结构化事件字段
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationMessage {
    pub phase: String,
    pub title: String,
    pub body: String,
    pub resource: String,
    pub event_type: String,
    pub severity: String,
}

impl NotificationMessage {
    fn parse(value: &str) -> Result<Self> {
        let message: Self =
            serde_json::from_str(value).map_err(|_| NotificationStoreError::Invalid)?;
        message.validate()?;
        Ok(message)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.phase.as_str(), "fault" | "recovery" | "test")
                && valid_code(&self.event_type, 40)
                && matches!(self.severity.as_str(), "info" | "warning" | "critical")
                && !self.title.trim().is_empty()
                && self.title.len() <= 160
                && self.body.len() <= 4000
                && self.resource.len() <= 128
                && !self.title.chars().any(char::is_control)
                && !self.resource.chars().any(char::is_control)
                && !self
                    .body
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t'),
            NotificationStoreError::Invalid
        );
        Ok(())
    }
}

/// 已被执行器领取的投递及该次尝试需要的参数
pub struct ClaimedDelivery {
    pub delivery: NotificationDelivery,
    pub attempt_id: String,
    pub channel: NotificationChannel,
    pub message: NotificationMessage,
    pub smtp: SmtpProgress,
}

/// 各位对应当前渠道版本内的收件人序号，不保存地址。
#[derive(Clone, Copy, Default)]
pub struct SmtpProgress {
    pub accepted: i64,
    pub refused: i64,
}

native_rows!(SmtpProgress {
    accepted: integer,
    refused: integer
});

/// 执行器报告的投递结果，区分成功、可重试和终止状态
pub enum DeliveryOutcome {
    Succeeded,
    Retry { at: i64, code: &'static str },
    Failed { code: &'static str },
    Uncertain { code: &'static str },
    Suppressed { code: &'static str },
}

impl Database {
    /// 启动时登记通知业务需要的默认定义
    pub(super) async fn seed_notifications(&self) -> Result<()> {
        let statement = if matches!(self.backend, Backend::Mysql) {
            "INSERT INTO notification_gate (id,epoch) VALUES(1,0),(2,0) ON DUPLICATE KEY UPDATE id=id"
        } else {
            "INSERT INTO notification_gate (id,epoch) VALUES(1,0),(2,0) ON CONFLICT(id) DO NOTHING"
        };
        native_write!(self, Lane::Management, connection, {
            sqlx::query(statement).execute(connection).await?;
            Ok(())
        })
    }

    /// 在分配容量或修改关联之前取得数据库写锁，跨实例保持同一顺序。
    pub(crate) async fn lock_native_notifications(&self) -> Result<NativeTransaction> {
        let mut tx = self.begin_native_write().await?;
        native_transaction!(&mut tx, connection, {
            sqlx::query("UPDATE notification_gate SET epoch=1-epoch WHERE id=1")
                .execute(connection)
                .await?;
        });
        Ok(tx)
    }
}

fn valid_code(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
