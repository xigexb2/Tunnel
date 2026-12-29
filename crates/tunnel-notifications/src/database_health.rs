//! 数据库故障时使用最近验证的有限运维配置进行尽力投递

use crate::{Notice, NotificationWorker, SendResult};
use anyhow::Result;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval, timeout},
};
use tunnel_session::State;
use tunnel_storage::{
    Database,
    history::AuditRow,
    notifications::{AlertRule, ChannelTemplate, NotificationChannel, SmtpProgress},
};
use uuid::Uuid;

const KIND: &str = "database_unavailable";
const CHANNEL_LIMIT: usize = 8;
const HEARTBEAT: Duration = Duration::from_secs(5);
const PROBE_DEADLINE: Duration = Duration::from_secs(3);
const REFRESH_DEADLINE: Duration = Duration::from_secs(5);
// 数据库不可读期间只短期沿用最近一次验证通过的管理员渠道配置
const CACHE_TTL: Duration = Duration::from_secs(60 * 60);
const SEND_DEADLINE: Duration = Duration::from_secs(6);

struct Target {
    rule: AlertRule,
    channel: NotificationChannel,
    fault_template: Option<ChannelTemplate>,
    recovery_template: Option<ChannelTemplate>,
}

/// 单个探测任务持有快照、连续故障与恢复时钟以及每渠道的尝试记录
#[derive(Default)]
pub(super) struct Monitor {
    config: Vec<Arc<Target>>,
    checked_at: Option<Instant>,
    failed_at: Option<Instant>,
    ready_at: Option<Instant>,
    attempted: HashMap<String, String>,
}

pub(super) async fn run(worker: Arc<NotificationWorker>, state: Arc<State>) {
    let mut timer = interval(HEARTBEAT);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        let alive = matches!(
            timeout(PROBE_DEADLINE, state.db.probe_notifications_database()).await,
            Ok(Ok(()))
        );
        if alive {
            worker
                .database_health
                .lock()
                .await
                .recover(&worker, &state.db)
                .await;
        } else {
            worker.send_database_fault().await;
        }
    }
}

impl Monitor {
    // 恢复后重新校验当前规则，再将故障期间的尽力尝试记入审计
    async fn recover(&mut self, worker: &NotificationWorker, db: &Database) {
        let now = *self.ready_at.get_or_insert_with(Instant::now);
        let refresh = self
            .checked_at
            .is_none_or(|last| last.elapsed() >= HEARTBEAT);
        if refresh {
            let Ok(Ok(config)) = timeout(REFRESH_DEADLINE, read_targets(worker, db)).await else {
                return;
            };
            self.config = config;
            self.checked_at = Some(Instant::now());
        }
        if self.failed_at.is_none() {
            return;
        }
        let at = tunnel_pki::now();
        let mut pending = false;
        for target in &self.config {
            let Some(event_id) = self.attempted.get(&target.channel.id) else {
                continue;
            };
            if now.elapsed() < seconds(target.rule.recover_after_secs) {
                pending = true;
                continue;
            }
            let row = audit_row(target, event_id, at);
            if !matches!(
                timeout(PROBE_DEADLINE, db.save_audit(&[row])).await,
                Ok(Ok(()))
            ) {
                pending = true;
                continue;
            }
            self.attempted.remove(&target.channel.id);
            if !target.rule.muted_at(at) {
                direct(worker, target, false, &Uuid::new_v4().to_string()).await;
            }
        }
        if !pending {
            self.failed_at = None;
            self.attempted.clear();
            tracing::info!("通知数据库恢复");
        }
    }

    pub(super) async fn fail(&mut self, worker: &Arc<NotificationWorker>) {
        self.ready_at = None;
        let now = tunnel_pki::now();
        let first = *self.failed_at.get_or_insert_with(|| {
            tracing::warn!("通知数据库不可用");
            Instant::now()
        });
        if self
            .checked_at
            .is_none_or(|last| last.elapsed() > CACHE_TTL)
        {
            return;
        }
        let mut sends = JoinSet::new();
        for target in &self.config {
            if first.elapsed() >= seconds(target.rule.fire_after_secs)
                && !target.rule.muted_at(now)
                && !self.attempted.contains_key(&target.channel.id)
            {
                let event_id = Uuid::new_v4().to_string();
                self.attempted
                    .insert(target.channel.id.clone(), event_id.clone());
                let target = target.clone();
                let worker = worker.clone();
                sends.spawn(async move { direct(&worker, &target, true, &event_id).await });
            }
        }
        // 所有渠道共享故障退出窗口，超时后由 JoinSet 取消剩余发送。
        let _ = timeout(SEND_DEADLINE, async {
            while sends.join_next().await.is_some() {}
        })
        .await;
    }
}

async fn read_targets(worker: &NotificationWorker, db: &Database) -> Result<Vec<Arc<Target>>> {
    let rules = db.notification_rules_for_kind(KIND, None, 32).await?;
    let mut result: Vec<Arc<Target>> = Vec::with_capacity(CHANNEL_LIMIT);
    for candidate in rules {
        if !db.notification_is_security_admin(&candidate.owner).await? {
            continue;
        }
        let Some(rule) = db
            .alert_rule(&candidate.owner, &candidate.id)
            .await?
            .filter(|rule| rule.enabled == 1 && rule.revision == candidate.revision)
        else {
            continue;
        };
        for id in &rule.channel_ids {
            if result.iter().any(|target| &target.channel.id == id) {
                continue;
            }
            if let Some(channel) = db.notification_channel(&rule.owner, id).await?
                && channel.enabled == 1
                && worker.valid_channel(&channel)
            {
                let (fault_template, recovery_template) = tokio::try_join!(
                    db.notification_template(&channel, KIND, "fault"),
                    db.notification_template(&channel, KIND, "recovery"),
                )?;
                result.push(Arc::new(Target {
                    rule: rule.clone(),
                    channel,
                    fault_template,
                    recovery_template,
                }));
                if result.len() == CHANNEL_LIMIT {
                    return Ok(result);
                }
            }
        }
    }
    Ok(result)
}

// 数据库故障路径无法租赁持久化队列，只进行一次限时投递尝试
async fn direct(worker: &NotificationWorker, target: &Target, active: bool, id: &str) {
    let title = if active {
        "数据库连接异常"
    } else {
        "数据库连接恢复"
    };
    let notice = Notice {
        id,
        title,
        body: "本通知由服务端健康监视器尽力发送，无持久化投递记录。",
        resource: "服务端数据库",
        event_type: KIND,
        severity: &target.rule.severity,
    };
    let (phase, template) = if active {
        ("fault", &target.fault_template)
    } else {
        ("recovery", &target.recovery_template)
    };
    tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", stage = phase, "正在发送数据库健康通知");
    let mut smtp = SmtpProgress::default();
    if !matches!(
        worker
            .send_channel(
                &target.channel,
                &notice,
                phase,
                template.as_ref(),
                &mut smtp,
                SEND_DEADLINE
            )
            .await,
        SendResult::Success
    ) {
        tracing::warn!("数据库健康通知未确认收到");
    } else {
        tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", stage = phase, "数据库健康通知已送达");
    }
}

fn seconds(value: i64) -> Duration {
    Duration::from_secs(value.max(0) as u64)
}

fn audit_row(target: &Target, event_id: &str, at: i64) -> AuditRow {
    AuditRow {
        happened_at: at,
        id: event_id.to_owned(),
        category: "notification".into(),
        owner: target.rule.owner.clone(),
        subject: "database".into(),
        source_addr: String::new(),
        action: "recovered".into(),
        reason: "non_persistent_notification_attempted".into(),
        generation: String::new(),
        protocol_version: String::new(),
    }
}
