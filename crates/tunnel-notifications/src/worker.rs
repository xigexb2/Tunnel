//! 领取、重试与发送之间以持久化租约隔离，取消时由租约自然回收

use crate::{
    Notice, SendResult, database_health, destination::Destination, email, http_sender, is_email,
    observation, templates::render_notice,
};
use anyhow::Result;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    sync::Mutex,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tunnel_gateway::{NativeIngress, PublicEndpoints};
use tunnel_session::State;
use tunnel_storage::{
    Database,
    notifications::{
        ChannelTemplate, ClaimedDelivery, DeliveryOutcome, NotificationChannel, NotificationCipher,
        SmtpProgress,
    },
};

const CONCURRENCY: usize = 8;
const LEASE_SECS: i64 = 45;
const ATTEMPT_LIMIT_SECS: i64 = 20;
const FAST_POLL: Duration = Duration::from_millis(250);
const IDLE_POLL: Duration = Duration::from_secs(2);
const ERROR_POLL: Duration = Duration::from_secs(5);
const HOUSEKEEPING: Duration = Duration::from_secs(300);

async fn prune_history(state: Arc<State>) {
    let mut timer = interval_at(Instant::now() + HOUSEKEEPING, HOUSEKEEPING);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        match state.db.prune_notifications(tunnel_pki::now()).await {
            Ok(0) => {}
            Ok(count) => {
                tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", count, "已清理过期通知记录")
            }
            Err(_) => tracing::warn!("通知历史清理暂时不可用"),
        }
    }
}

/// 启动时一次读取出站配置，运行过程中只租赁可发送的持久化投递
pub struct NotificationWorker {
    destination: Destination,
    cipher: Arc<NotificationCipher>,
    pub(super) database_health: Mutex<database_health::Monitor>,
}

impl NotificationWorker {
    /// 加载进程级出站策略及凭据解密器，策略配置无效时拒绝创建
    pub fn load(cipher: Arc<NotificationCipher>) -> Result<Self> {
        Ok(Self {
            destination: Destination::load()?,
            cipher,
            database_health: Mutex::default(),
        })
    }

    /// 有投递实例时同时运行出站调度与采样；仅采样模式仍推进告警和清理历史
    pub async fn run_optional(
        worker: Option<Arc<Self>>,
        state: Arc<State>,
        native: Arc<NativeIngress>,
        public: &PublicEndpoints,
        data: &Path,
    ) {
        let Some(worker) = worker else {
            tokio::join!(
                observation::run(state.clone(), native, public, data),
                prune_history(state),
            );
            return;
        };
        tokio::join!(
            worker.clone().schedule(state.clone()),
            database_health::run(worker, state.clone()),
            observation::run(state.clone(), native, public, data),
            prune_history(state),
        );
    }

    /// 数据库探测失败时，使用进程内最近验证的配置进行尽力投递。
    pub async fn send_database_fault(self: &Arc<Self>) {
        self.database_health.lock().await.fail(self).await;
    }

    // 单个调度器仅在有空余槽位时领取租约，取消时 JoinSet 会停止子任务
    async fn schedule(self: Arc<Self>, state: Arc<State>) {
        let mut jobs = JoinSet::new();
        let mut next_poll = Instant::now();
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
            tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", delivery = %lease.delivery.id, count = lease.delivery.attempts, "开始投递通知");
            let budget = deadline
                .saturating_sub(tunnel_pki::now())
                .clamp(0, ATTEMPT_LIMIT_SECS) as u64;
            let result = self
                .send(db, &lease, &mut smtp, Duration::from_secs(budget))
                .await;
            classify(&lease, result, tunnel_pki::now())
        };
        let now = tunnel_pki::now();
        let elapsed = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
        // 只记录发送器分类和尝试编号，投递主体、接收方和渠道配置均不进入运行日志。
        let (stage, code) = match &outcome {
            DeliveryOutcome::Succeeded => ("sent", "ok"),
            DeliveryOutcome::Retry { code, .. } => ("retry", *code),
            DeliveryOutcome::Failed { code } => ("failed", *code),
            DeliveryOutcome::Uncertain { code } => ("uncertain", *code),
            DeliveryOutcome::Suppressed { code } => ("suppressed", *code),
        };
        let saved = db
            .finish_notification(&lease, outcome, now, elapsed, email.then_some(smtp))
            .await?;
        if !saved {
            tracing::warn!(target: "tunnel_console::management", runtime_event = "console.step", delivery = %lease.delivery.id, stage, "投递租约已失效，未登记本次结果");
        } else if stage == "sent" {
            tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", delivery = %lease.delivery.id, elapsed_ms = elapsed, "通知投递已完成");
        } else if stage == "suppressed" {
            tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", delivery = %lease.delivery.id, code, "配置已变更，本次通知已取消");
        } else {
            tracing::warn!(target: "tunnel_console::management", runtime_event = "console.step", delivery = %lease.delivery.id, stage, code, elapsed_ms = elapsed, "通知未确认送达");
        }
        Ok(())
    }

    // 读取模板与出站发送共用一次尝试的预算，避免模板读取耗尽租约后仍出站
    async fn send(
        &self,
        db: &Database,
        lease: &ClaimedDelivery,
        smtp: &mut SmtpProgress,
        budget: Duration,
    ) -> SendResult {
        if budget.is_zero() {
            return SendResult::Retry("request_timeout", None);
        }
        let notice = Notice {
            id: &lease.delivery.id,
            title: &lease.message.title,
            body: &lease.message.body,
            resource: &lease.message.resource,
            event_type: &lease.message.event_type,
            severity: &lease.message.severity,
        };
        let phase = &lease.message.phase;
        let start = Instant::now();
        let Ok(Ok(custom)) = timeout(
            budget,
            db.notification_template(&lease.channel, notice.event_type, phase),
        )
        .await
        else {
            return SendResult::Retry("template_storage_unavailable", None);
        };
        let remaining = budget.saturating_sub(start.elapsed());
        self.send_channel(
            &lease.channel,
            &notice,
            phase,
            custom.as_ref(),
            smtp,
            remaining,
        )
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
        phase: &str,
        custom: Option<&ChannelTemplate>,
        smtp: &mut SmtpProgress,
        budget: Duration,
    ) -> SendResult {
        if budget.is_zero() {
            return SendResult::Retry("request_timeout", None);
        }
        let Ok(config) = self.cipher.open(channel) else {
            return SendResult::Failed("channel_secret_unavailable");
        };
        let kind = channel.kind.as_str();
        let Ok((title, body)) = render_notice(kind, phase, notice, custom) else {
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
                    http_sender::send(&self.destination, kind, &settings, notice, phase),
                )
                .await
                .unwrap_or(SendResult::Retry("request_timeout", None)),
                Err(_) => SendResult::Failed("invalid_config"),
            }
        }
    }
}

// 合并带抖动的退避与服务器建议等待时间，再应用消息有效期和最大尝试次数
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
