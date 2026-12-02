//! 平台签名各自使用官方字段和时间戳单位

use super::settings::{Format, Settings};
use crate::{Notice, SendResult};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderValue};
use ring::hmac;
use serde_json::json;
use url::Url;

pub(super) fn render(
    kind: &str,
    config: &Settings,
    notice: &Notice<'_>,
    url: &mut Url,
    now: i64,
) -> Result<Vec<u8>> {
    let mut text = format!("{}\n{}", notice.title, notice.body);
    if let Some(keyword) = &config.keyword
        && !text.contains(keyword.as_str())
    {
        text = format!("[{keyword}] {text}");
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
            json!({"msgtype": "text", "text": {"content": text},
                "at": {"atMobiles": config.mentions, "isAtAll": config.mention_all}})
        }
        "wecom" if config.format == Format::Markdown => {
            json!({"msgtype":"markdown", "markdown": {"content": escape_markdown(&text)}})
        }
        "wecom" => {
            let mut mentions = config.mentions.clone();
            if config.mention_all {
                mentions.push("@all".into());
            }
            json!({"msgtype":"text", "text": {"content": text, "mentioned_list": mentions}})
        }
        "feishu" => {
            // 飞书文本支持提及标记，使用全角括号保持字面含义。
            let text = text.replace('<', "＜").replace('>', "＞");
            let mut message = json!({"msg_type": "text", "content": {"text": text}});
            if let Some(secret) = &config.signing_secret {
                let timestamp = now.to_string();
                let signed = signature(format!("{timestamp}\n{secret}").as_bytes(), &[]);
                message["timestamp"] = json!(timestamp);
                message["sign"] = json!(signed);
            }
            message
        }
        _ => json!({"delivery_id": notice.id, "title": notice.title, "body": notice.body,
            "resource": notice.resource, "event_type": notice.event_type, "severity": notice.severity}),
    };
    let body = serde_json::to_vec(&body)?;
    let max = match kind {
        "dingtalk" => 4096,
        "wecom" => 2048,
        _ => 8192,
    };
    ensure!(body.len() <= max, "通知正文过长");
    Ok(body)
}

fn escape_markdown(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    for ch in value.chars() {
        if "[\\]<>\u{60}*_#|~".contains(ch) {
            result.push('\\');
        }
        result.push(ch);
    }
    result
}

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
