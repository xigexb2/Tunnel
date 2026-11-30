#![forbid(unsafe_code)]

//! 通知渠道配置校验和持久化投递运行时

mod database_health;
mod destination;
mod email;
mod http_sender;
mod observation;
mod templates;
mod worker;

pub use templates::NotificationTemplates;
pub use worker::NotificationWorker;

use anyhow::{Result, bail};
use serde_json::Value;
use std::time::Duration;

/// 校验已解密的渠道配置，错误不含受保护的输入
pub fn validate_channel(kind: &str, config: &Value) -> Result<()> {
    match kind {
        "webhook" | "dingtalk" | "wecom" | "feishu" => {
            http_sender::Settings::parse(kind, config)?;
        }
        "email" | "smtp" => {
            email::Settings::parse(config)?;
        }
        _ => bail!("不支持的通知渠道"),
    }
    Ok(())
}

/// 投递上下文只接收业务摘要，渠道凭据不参与模板渲染
struct Notice<'a> {
    id: &'a str,
    title: &'a str,
    body: &'a str,
    resource: &'a str,
    event_type: &'a str,
    severity: &'a str,
}

fn is_email(kind: &str) -> bool {
    matches!(kind, "email" | "smtp")
}

enum SendResult {
    Success,
    Retry(&'static str, Option<Duration>),
    Failed(&'static str),
    Uncertain(&'static str),
}
