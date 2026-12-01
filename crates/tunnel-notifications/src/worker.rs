//! 领取、重试与发送之间以持久化租约隔离，取消时由租约自然回收

use crate::{
    Notice, NotificationTemplates, SendResult, database_health, destination::Destination, email,
    http_sender, is_email, observation,
};
use anyhow::Result;
use std::{future::pending, path::Path, sync::Arc, time::Duration};
use tokio::{
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::{
    Database,
    notifications::{
        ClaimedDelivery, DeliveryOutcome, NotificationChannel, NotificationCipher, SmtpProgress,
    },
};

const CONCURRENCY: usize = 8;
const LEASE_SECS: i64 = 45;
const ATTEMPT_LIMIT_SECS: i64 = 20;
const FAST_POLL: Duration = Duration::from_millis(250);
const IDLE_POLL: Duration = Duration::from_secs(2);
const ERROR_POLL: Duration = Duration::from_secs(5);
const HOUSEKEEPING: Duration = Duration::from_secs(300);

/// 启动时一次读取出站配置，运行过程中只租赁可发送的持久化投递
pub struct NotificationWorker {
    destination: Destination,
    cipher: Arc<NotificationCipher>,
    templates: Arc<NotificationTemplates>,
}

impl NotificationWorker {
    pub fn load(cipher: Arc<NotificationCipher>) -> Result<Self> {
        Ok(Self {
            destination: Destination::load()?,
            cipher,
            templates: Arc::new(NotificationTemplates::load()?),
        })
    }

    /// 返回与当前投递流程一致的模板快照。
    pub fn templates(&self) -> Arc<NotificationTemplates> {
        self.templates.clone()
    }

    pub async fn run_optional(
        worker: Option<Self>,
        state: Arc<State>,
        native: Arc<NativeIngress>,
        data: &Path,
    ) {
        let Some(worker) = worker else {
            return pending().await;
        };
        let worker = Arc::new(worker);
        tokio::join!(
            worker.clone().schedule(state.clone()),
            database_health::run(worker, state.clone()),
            observation::run(state, native, data),
        );
    }

    async fn schedule(self: Arc<Self>, state: Arc<State>) {
        let mut jobs = JoinSet::new();
        let mut next_poll = Instant::now();
        let mut retention = interval_at(Instant::now() + HOUSEKEEPING, HOUSEKEEPING);
        retention.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(next_poll), if jobs.len() < CONCURRENCY => {
                    let result = state.db.claim_notification(LEASE_SECS).await;
                    let delay = match result {
                        Ok(Some(lease)) => {
                            let state = state.clone();
                            let worker = self.clone();
                            jobs.spawn(async move { worker.perform(&state.db, lease).await });
                            FAST_POLL
                        }
                        Ok(None) => IDLE_POLL,
                        Err(_) => {
                            tracing::warn!("通知队列暂时不可用");
                            ERROR_POLL
                        }
                    };
                    next_poll = Instant::now() + delay;
                }
                Some(result) = jobs.join_next() => {
                    if !matches!(result, Ok(Ok(()))) {
                        tracing::warn!("通知结果写入失败，租约超时后重新协调");
                    }
                }
                _ = retention.tick() => {
                    if state.db.prune_notifications(tunnel_pki::now()).await.is_err() {
                        tracing::warn!("通知历史清理暂时不可用");
                    }
                }
            }
        }
    }

    async fn perform(&self, db: &Database, mut lease: ClaimedDelivery) -> Result<()> {
        let start = Instant::now();
        // 留出结果写回窗口，发送请求不会跨过本次租约截止时间
        let deadline = lease
            .delivery
            .expires_at
            .min(lease.delivery.next_at.saturating_sub(2));
        let mut smtp = lease.smtp;
        let email = is_email(&lease.channel.kind);
        let outcome = if deadline <= tunnel_pki::now() {
            DeliveryOutcome::Failed {
                code: "delivery_expired",
            }
        } else if !db.begin_notification_send(&lease).await? {
            DeliveryOutcome::Suppressed {
                code: "stale_configuration",
            }
        } else {
            lease.delivery.attempts += 1;
            let budget = deadline
                .saturating_sub(tunnel_pki::now())
                .clamp(0, ATTEMPT_LIMIT_SECS) as u64;
            let result = self
                .send(&lease, &mut smtp, Duration::from_secs(budget))
                .await;
            classify(&lease, result, tunnel_pki::now())
        };
        let now = tunnel_pki::now();
        let elapsed = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
        let _ = db
            .finish_notification(&lease, outcome, now, elapsed, email.then_some(smtp))
            .await?;
        Ok(())
    }

    async fn send(
        &self,
        lease: &ClaimedDelivery,
        smtp: &mut SmtpProgress,
        budget: Duration,
    ) -> SendResult {
        let notice = Notice {
            id: &lease.delivery.id,
            title: &lease.message.title,
            body: &lease.message.body,
            resource: &lease.message.resource,
            event_type: &lease.message.event_type,
            severity: &lease.message.severity,
        };
        self.send_channel(&lease.channel, &notice, smtp, budget)
            .await
    }

    pub(super) fn valid_channel(&self, channel: &NotificationChannel) -> bool {
        self.cipher
            .open(channel)
            .is_ok_and(|config| crate::validate_channel(&channel.kind, &config).is_ok())
    }

    pub(super) async fn send_channel(
        &self,
        channel: &NotificationChannel,
        notice: &Notice<'_>,
        smtp: &mut SmtpProgress,
        budget: Duration,
    ) -> SendResult {
        let Ok(config) = self.cipher.open(channel) else {
            return SendResult::Failed("channel_secret_unavailable");
        };
        let kind = channel.kind.as_str();
        let Ok((title, body)) = self.templates.render(kind, notice) else {
            return SendResult::Failed("invalid_template_output");
        };
        let notice = &Notice {
            title: &title,
            body: &body,
            ..*notice
        };
        if is_email(kind) {
            match email::Settings::parse(&config) {
                Ok(settings) => {
                    email::send(&self.destination, &settings, notice, smtp, budget).await
                }
                Err(_) => SendResult::Failed("invalid_config"),
            }
        } else {
            match http_sender::Settings::parse(kind, &config) {
                Ok(settings) => timeout(
                    budget,
                    http_sender::send(&self.destination, kind, &settings, notice),
                )
                .await
                .unwrap_or(SendResult::Retry("request_timeout", None)),
                Err(_) => SendResult::Failed("invalid_config"),
            }
        }
    }
}

fn classify(lease: &ClaimedDelivery, result: SendResult, now: i64) -> DeliveryOutcome {
    match result {
        SendResult::Success => DeliveryOutcome::Succeeded,
        SendResult::Failed(code) => DeliveryOutcome::Failed { code },
        SendResult::Uncertain(code) => DeliveryOutcome::Uncertain { code },
        SendResult::Retry(code, retry_after) => {
            let delivery = &lease.delivery;
            let shift = delivery.attempts.saturating_sub(1).clamp(0, 6) as u32;
            let backoff = (2_i64 << shift).min(120);
            let jitter = rand::random_range(0..=backoff / 2);
            let requested = retry_after
                .map(|value| value.as_secs().min(300) as i64)
                .unwrap_or(0);
            let at = now.saturating_add((backoff + jitter).max(requested));
            if delivery.attempts < delivery.max_attempts && at < delivery.expires_at {
                DeliveryOutcome::Retry { at, code }
            } else {
                DeliveryOutcome::Failed { code }
            }
        }
    }
}
