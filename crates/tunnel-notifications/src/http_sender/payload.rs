//! 平台签名各自使用官方字段和时间戳单位

use super::settings::Settings;
use crate::{Notice, SendResult};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderValue};
use ring::hmac;
use serde_json::{Value, json};
use std::borrow::Cow;
use url::Url;

const MAX_PAYLOAD_BYTES: usize = 8192;

/// 按渠道构造报文，签名使用本次发送的时间与对应平台约定
pub(super) fn render(
    kind: &str,
    config: &Settings,
    notice: &Notice<'_>,
    phase: &str,
    url: &mut Url,
    now: i64,
) -> Result<Vec<u8>, SendResult> {
    if kind == "webhook" {
        let bytes = notice.body.as_bytes();
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(SendResult::Failed("message_too_large"));
        }
        if !serde_json::from_slice::<Value>(bytes).is_ok_and(|body| body.is_object()) {
            return Err(SendResult::Failed("invalid_message"));
        }
        return Ok(bytes.to_vec());
    }

    let body = match kind {
        "dingtalk" => {
            if let Some(secret) = &config.signing_secret {
                let timestamp = now.saturating_mul(1000).to_string();
                let sign = signature(
                    secret.as_bytes(),
                    format!("{timestamp}\n{secret}").as_bytes(),
                );
                url.query_pairs_mut()
                    .append_pair("timestamp", &timestamp)
                    .append_pair("sign", &sign);
            }
            let mut markdown = markdown_body(config, notice);
            for mobile in &config.mentions {
                // 钉钉 Markdown 在正文中引用手机号后才会触发对应的提醒。
                let digits = mobile.strip_prefix('+').unwrap_or(mobile);
                if !digits.is_empty() && digits.bytes().all(|value| value.is_ascii_digit()) {
                    let text = markdown.to_mut();
                    text.push_str("\n\n@");
                    text.push_str(mobile);
                }
            }
            if markdown.trim().is_empty() {
                markdown = Cow::Owned(markdown_title(notice.title));
            }
            json!({"msgtype": "markdown", "markdown": {"title": notice.title, "text": markdown},
                "at": {"atMobiles": config.mentions, "isAtAll": config.mention_all}})
        }
        "wecom" => {
            // 标题是纯文本，模板正文已经按 Markdown 渲染。
            let markdown = markdown_body(config, notice);
            let content = format!("## {}\n\n{markdown}", markdown_title(notice.title));
            if content.len() > 4096 {
                return Err(SendResult::Failed("message_too_large"));
            }
            json!({"msgtype":"markdown", "markdown": {"content": content}})
        }
        "feishu" => {
            let markdown = markdown_body(config, notice);
            let mut elements = Vec::with_capacity(1);
            if !markdown.trim().is_empty() {
                elements.push(json!({"tag": "markdown", "content": markdown}));
            }
            let color = match (phase, notice.severity) {
                ("recovery", _) => "green",
                ("test", _) | (_, "info") => "blue",
                (_, "critical") => "red",
                _ => "orange",
            };
            let mut message = json!({
                "msg_type": "interactive",
                "card": {
                    "header": {
                        "template": color,
                        "title": {"tag": "plain_text", "content": notice.title}
                    },
                    "elements": elements
                }
            });
            if let Some(secret) = &config.signing_secret {
                let timestamp = now.to_string();
                let signed = signature(format!("{timestamp}\n{secret}").as_bytes(), &[]);
                message["timestamp"] = json!(timestamp);
                message["sign"] = json!(signed);
            }
            message
        }
        _ => return Err(SendResult::Failed("invalid_config")),
    };
    let body = serde_json::to_vec(&body).map_err(|_| SendResult::Failed("invalid_message"))?;
    if body.len() > MAX_PAYLOAD_BYTES {
        return Err(SendResult::Failed("message_too_large"));
    }
    Ok(body)
}

fn markdown_body<'a>(config: &Settings, notice: &'a Notice<'_>) -> Cow<'a, str> {
    match &config.keyword {
        Some(keyword) if !notice.body.contains(keyword) => {
            Cow::Owned(format!("[{keyword}]\n\n{}", notice.body))
        }
        _ => Cow::Borrowed(notice.body),
    }
}

fn markdown_title(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    for ch in value.chars() {
        if "[\\]<>()\u{60}*_#|~!".contains(ch) {
            result.push('\\');
        }
        result.push(if ch == '@' { '＠' } else { ch });
    }
    result
}

/// 对时间戳、固定投递标识和实际请求正文签名，接收方可据此验签和去重
pub(super) fn sign_webhook(
    headers: &mut HeaderMap,
    settings: &Settings,
    id: &str,
    at: i64,
    payload: &[u8],
) -> Result<(), SendResult> {
    let id_header = HeaderValue::from_str(id).map_err(|_| SendResult::Failed("invalid_message"))?;
    headers.insert("x-notification-id", id_header);
    if let Some(secret) = &settings.signing_secret {
        let timestamp = at.to_string();
        let mut source = format!("{timestamp}.{id}.").into_bytes();
        source.extend_from_slice(payload);
        let sig = signature(secret.as_bytes(), &source);
        let sig =
            HeaderValue::from_str(&sig).map_err(|_| SendResult::Failed("invalid_signature"))?;
        let timestamp = HeaderValue::from_str(&timestamp)
            .map_err(|_| SendResult::Failed("invalid_signature"))?;
        headers.insert("x-notification-timestamp", timestamp);
        headers.insert("x-notification-signature", sig);
    }
    Ok(())
}

fn signature(key: &[u8], data: &[u8]) -> String {
    STANDARD.encode(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data))
}
