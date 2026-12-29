//! 服务端 DDNS 调度器与服务商 HTTP 适配器。

mod providers;
mod providers_cn;
mod providers_extra;
mod providers_extra_impl;
mod providers_extra_records;
mod providers_extra_values;
mod providers_factory;
mod providers_public;

use anyhow::{Context, Result};
use std::{sync::Arc, time::Duration};
use tokio::time::{MissedTickBehavior, interval};
use tunnel_ddns::{DdnsProviderKind, DdnsRecordValue, RetryClass, RetryPolicy, apply_update};
use tunnel_session::State;
use tunnel_storage::DeviceKeyCipher;

const TICK: Duration = Duration::from_secs(15);
const MAX_JOBS: usize = 8;

/// 周期扫描处于 Updating 状态的任务并执行 DNS 服务商更新。
pub(crate) async fn run(state: Arc<State>, cipher: Arc<DeviceKeyCipher>) {
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_JOBS));
    loop {
        tick.tick().await;
        let rows = match state.db.ddns_tasks_all().await {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(%error, "读取 DDNS 调度任务失败");
                continue;
            }
        };
        for row in rows {
            if !row.task.enabled {
                continue;
            }
            if !matches!(
                row.state.state,
                tunnel_ddns::DdnsState::Updating | tunnel_ddns::DdnsState::Backoff
            ) || row
                .state
                .next_attempt_at
                .is_some_and(|at| at > tunnel_pki::now())
                || (row.task.record_kind.is_address_record() && row.state.last_confirmed.is_none())
                || (!row.task.record_kind.is_address_record() && row.state.manual_value.is_none())
            {
                continue;
            }
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                break;
            };
            let state = state.clone();
            let cipher = cipher.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let id = row.task.id;
                tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", task = %id, "开始执行动态 DNS 更新任务");
                if let Err(error) = update_one(&state, &cipher, row).await {
                    // 服务商错误可能带有请求地址或认证参数，终端和文件都只保留受控分类。
                    let code = class_name(classify(&error));
                    tracing::warn!(target: "tunnel_console::server", runtime_event = "console.step", task = %id, code, "动态 DNS 更新未完成");
                    tracing::warn!(task = %id, code, "DDNS 服务商更新失败");
                }
            });
        }
    }
}

async fn update_one(
    state: &State,
    cipher: &DeviceKeyCipher,
    row: tunnel_storage::DdnsTaskRow,
) -> Result<()> {
    let task = row.task;
    let target = if task.record_kind.is_address_record() {
        DdnsRecordValue::Address(
            row.state
                .last_confirmed
                .clone()
                .context("DDNS 更新缺少确认地址")?,
        )
    } else {
        row.state
            .manual_value
            .clone()
            .context("文本 DDNS 记录尚未配置手动值")?
    };
    let credential_id = task
        .credential_id
        .as_deref()
        .context("DDNS 任务未配置服务商凭据")?;
    let credential = state
        .db
        .ddns_credential(&task.owner, credential_id)
        .await?
        .context("DDNS 服务商凭据不存在")?;
    let provider_kind = DdnsProviderKind::parse(&credential.provider)?;
    let plaintext =
        cipher.open_ddns_credentials(&task.owner, &credential.credential_id, &credential.sealed)?;
    let provider = providers::build(provider_kind, &plaintext)?;
    let marker = format!("xigexb-tunnel:{}", task.id);
    tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", task = %task.id, provider = credential.provider.as_str(), "正在核对并更新 DNS 服务商记录");
    let result = apply_update(provider.as_ref(), &task, &row.state, target, &marker).await;
    let now = tunnel_pki::now();
    let mut next = row.state;
    match result {
        Ok(result) => {
            next.state = tunnel_ddns::DdnsState::Healthy;
            if let DdnsRecordValue::Address(address) = &result.value {
                next.server_record = Some(address.address);
                next.last_written = Some(address.address);
            } else {
                next.manual_value = Some(result.value.clone());
            }
            next.last_provider_record_id = result.record_id;
            next.last_success_at = Some(now);
            next.next_attempt_at = None;
            next.failure_code = None;
        }
        Err(error) => {
            let class = classify(&error);
            let attempt = next
                .failure_code
                .as_deref()
                .and_then(|value| value.strip_prefix("retry:"))
                .and_then(|value| value.parse::<u16>().ok())
                .unwrap_or(0)
                .saturating_add(1);
            let decision = RetryPolicy::default().decide(class, attempt);
            next.state = if decision.retry {
                tunnel_ddns::DdnsState::Backoff
            } else {
                tunnel_ddns::DdnsState::Conflict
            };
            next.next_attempt_at = decision.retry.then_some(now + decision.delay_secs as i64);
            next.failure_code = Some(if decision.retry {
                format!("retry:{attempt}")
            } else {
                class_name(class).to_owned()
            });
            let saved = state
                .db
                .update_ddns_state(&task.owner, task.id, &next, now)
                .await?;
            if saved && let Some(at) = next.next_attempt_at {
                tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", task = %task.id, count = attempt, next_attempt_at = at, "动态 DNS 已安排重试");
            }
            return Err(error);
        }
    }
    if state
        .db
        .update_ddns_state(&task.owner, task.id, &next, now)
        .await?
    {
        tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", task = %task.id, "动态 DNS 更新完成，已保存记录状态");
    } else {
        tracing::warn!(target: "tunnel_console::server", runtime_event = "console.step", task = %task.id, "动态 DNS 任务已变更，未写入更新结果");
    }
    Ok(())
}

fn classify(error: &anyhow::Error) -> RetryClass {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("429") || message.contains("rate") {
        RetryClass::RateLimited
    } else if message.contains("conflict") || message.contains("被外部修改") {
        RetryClass::Conflict
    } else if message.contains("401") || message.contains("403") || message.contains("credential") {
        RetryClass::InvalidCredentials
    } else if message.contains("timeout") || message.contains("tempor") || message.contains("503") {
        RetryClass::Temporary
    } else {
        RetryClass::Permanent
    }
}

fn class_name(class: RetryClass) -> &'static str {
    match class {
        RetryClass::Success => "success",
        RetryClass::Temporary => "temporary_failure",
        RetryClass::RateLimited => "rate_limited",
        RetryClass::Conflict => "remote_record_conflict",
        RetryClass::InvalidCredentials => "invalid_credentials",
        RetryClass::Permanent => "permanent_failure",
    }
}
