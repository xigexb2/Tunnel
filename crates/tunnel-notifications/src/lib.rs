#![forbid(unsafe_code)]

//! 通知渠道配置校验和持久化投递运行时

mod database_health;
mod destination;
mod email;
mod http_sender;
mod observation;
pub mod templates;
mod worker;
pub use worker::NotificationWorker;

use anyhow::{Result, bail};
use serde_json::Value;
use std::time::Duration;

/// 校验已解密的渠道配置，错误不含受保护的输入
/// 只校验当前渠道支持的字段和端点格式，不发起网络连接
pub fn validate_channel(kind: &str, config: &Value) -> Result<()> {
    match kind {
        "webhook" | "dingtalk" | "wecom" | "feishu" => {
            http_sender::Settings::parse(kind, config)?;
        }
        "email" => {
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
    kind == "email"
}

/// 渠道返回给投递调度器的分类，原因码可写入历史记录
enum SendResult {
    Success,
    /// 暂时失败，可带渠道提供的最低等待时长
    Retry(&'static str, Option<Duration>),
    /// 永久失败，或当前渠道配置无效
    Failed(&'static str),
    /// 请求可能已被接收，自动重试可能引起重复投递
    Uncertain(&'static str),
}
