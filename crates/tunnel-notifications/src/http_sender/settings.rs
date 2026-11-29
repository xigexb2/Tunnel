//! 校验渠道特有字段，解析失败时只返回受控错误

use crate::destination::{local_http_endpoint, server_name};
use anyhow::{Context, Result, ensure};
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeMap, net::SocketAddr};
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    url: String,
    pub(super) signing_secret: Option<String>,
    pub(super) keyword: Option<String>,
    #[serde(default)]
    pub(super) mentions: Vec<String>,
    #[serde(default)]
    pub(super) mention_all: bool,
    #[serde(default)]
    pub(super) format: Format,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    pub(super) response_code_field: Option<String>,
    pub(super) response_code_value: Option<i64>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Format {
    #[default]
    Text,
    Markdown,
}

impl Settings {
    pub(crate) fn parse(kind: &str, value: &Value) -> Result<Self> {
        let settings: Self = serde_json::from_value(value.clone())
            .map_err(|_| anyhow::anyhow!("HTTP 通知配置字段无效"))?;
        settings.url(kind)?;
        ensure!(
            settings.signing_secret.as_ref().is_none_or(|v| {
                !v.is_empty() && v.len() <= 256 && !v.chars().any(char::is_control)
            }),
            "通知签名密钥无效"
        );
        ensure!(
            settings.signing_secret.is_none() || kind != "wecom",
            "企业微信机器人不接受签名密钥"
        );
        ensure!(
            settings.keyword.as_ref().is_none_or(|v| {
                !v.is_empty() && v.len() <= 80 && !v.chars().any(char::is_control)
            }),
            "机器人关键词无效"
        );
        ensure!(
            settings.mentions.len() <= 20
                && settings.mentions.iter().all(|value| {
                    !value.is_empty()
                        && value.len() <= 64
                        && value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'-' | b'_' | b'+' | b'@' | b'.')
                        })
                }),
            "机器人提醒对象无效"
        );
        ensure!(
            (matches!(kind, "dingtalk" | "wecom") && settings.format == Format::Text)
                || (!settings.mention_all && settings.mentions.is_empty()),
            "当前消息格式不接受机器人提醒对象"
        );
        ensure!(
            settings.format == Format::Text || kind == "wecom",
            "当前仅企业微信支持 Markdown 通知"
        );
        ensure!(
            kind == "webhook" || settings.headers.is_empty(),
            "自定义请求头仅用于 Webhook"
        );
        ensure!(settings.headers.len() <= 12, "Webhook 请求头数量超限");
        settings.header_map()?;
        ensure!(
            settings.response_code_field.is_some() == settings.response_code_value.is_some()
                && settings.response_code_field.as_ref().is_none_or(|field| {
                    kind == "webhook"
                        && !field.is_empty()
                        && field.len() <= 64
                        && field
                            .bytes()
                            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
                }),
            "Webhook 响应码配置无效"
        );
        Ok(settings)
    }

    pub(super) fn url(&self, kind: &str) -> Result<Url> {
        let raw = self.url.as_str();
        ensure!(
            raw.len() <= 2048 && !raw.chars().any(char::is_control),
            "通知 URL 无效"
        );
        let url = Url::parse(raw).map_err(|_| anyhow::anyhow!("通知 URL 无效"))?;
        let host = server_name(
            url.host_str()
                .context("通知 URL 缺少服务器")?
                .trim_matches(['[', ']']),
        )?;
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && !raw.split_once("://").is_some_and(|(_, rest)| rest
                    .split(['/', '?', '#'])
                    .next()
                    .is_some_and(|a| a.contains('@'))),
            "通知 URL 不接受用户信息与片段"
        );
        if url.scheme() == "http" && kind == "webhook" {
            let address = host
                .parse()
                .ok()
                .zip(url.port_or_known_default())
                .map(|(ip, port)| SocketAddr::new(ip, port));
            ensure!(
                address.is_some() && address == local_http_endpoint()?,
                "仅批准的回环测试地址可使用 HTTP"
            );
            return Ok(url);
        }
        ensure!(
            url.scheme() == "https" && url.port_or_known_default() == Some(443),
            "通知 URL 必须使用 HTTPS 443"
        );
        let valid = match kind {
            "dingtalk" => {
                host == "oapi.dingtalk.com"
                    && url.path() == "/robot/send"
                    && has_token(&url, "access_token")
                    && !url
                        .query_pairs()
                        .any(|(key, _)| matches!(key.as_ref(), "timestamp" | "sign"))
            }
            "wecom" => {
                host == "qyapi.weixin.qq.com"
                    && url.path() == "/cgi-bin/webhook/send"
                    && has_token(&url, "key")
            }
            "feishu" => {
                host == "open.feishu.cn"
                    && url
                        .path()
                        .strip_prefix("/open-apis/bot/v2/hook/")
                        .is_some_and(|key| {
                            key.len() >= 16
                                && key
                                    .bytes()
                                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                        })
            }
            "webhook" => true,
            _ => false,
        };
        ensure!(valid, "通知 URL 与平台类型不匹配");
        Ok(url)
    }

    pub(super) fn header_map(&self) -> Result<HeaderMap> {
        let mut result = HeaderMap::new();
        for (name, value) in &self.headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| anyhow::anyhow!("Webhook 请求头名无效"))?;
            ensure!(
                name.as_str() == "authorization"
                    || (name.as_str().starts_with("x-")
                        && !matches!(
                            name.as_str(),
                            "x-forwarded-for"
                                | "x-forwarded-host"
                                | "x-forwarded-proto"
                                | "x-real-ip"
                                | "x-http-method-override"
                                | "x-original-url"
                                | "x-rewrite-url"
                                | "x-notification-id"
                                | "x-notification-timestamp"
                                | "x-notification-signature"
                        )),
                "Webhook 请求头未获授权"
            );
            ensure!(
                value.len() <= 512 && !value.chars().any(char::is_control),
                "Webhook 请求头值无效"
            );
            let value = HeaderValue::from_str(value)
                .map_err(|_| anyhow::anyhow!("Webhook 请求头值无效"))?;
            ensure!(result.insert(name, value).is_none(), "Webhook 请求头重复");
        }
        Ok(result)
    }
}

fn has_token(url: &Url, key: &str) -> bool {
    let mut found = url.query_pairs().filter(|(name, _)| name == key);
    found.next().is_some_and(|(_, value)| !value.is_empty()) && found.next().is_none()
}
