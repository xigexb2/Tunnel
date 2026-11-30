//! SMTP 只通过验证身份的加密连接提交邮件

mod protocol;

use crate::{
    Notice, SendResult,
    destination::{Destination, server_name},
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use protocol::{Connection, Reply};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::HashSet, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::client::TlsStream;
use tunnel_storage::notifications::SmtpProgress;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    host: String,
    port: Option<u16>,
    #[serde(default)]
    mode: Mode,
    username: Option<String>,
    password: Option<String>,
    sender: String,
    recipients: Vec<String>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    Tls,
    Starttls,
}

impl Settings {
    pub(super) fn parse(value: &Value) -> Result<Self> {
        let mut config: Self = serde_json::from_value(value.clone())
            .map_err(|_| anyhow::anyhow!("SMTP 配置字段无效"))?;
        config.host = server_name(&config.host)?;
        ensure!(
            matches!(config.port, None | Some(465 | 587)),
            "SMTP 端口仅支持 465 或 587"
        );
        ensure!(
            config.username.is_some() == config.password.is_some()
                && config
                    .username
                    .as_ref()
                    .is_none_or(|value| valid_credential(value, 254))
                && config
                    .password
                    .as_ref()
                    .is_none_or(|value| valid_credential(value, 512)),
            "SMTP 账号密码必须配对且长度有效"
        );
        ensure!(mailbox(&config.sender), "SMTP 发件地址无效");
        ensure!(
            config.recipients.len() <= 20 && !config.recipients.is_empty(),
            "SMTP 收件人数须为 1 至 20"
        );
        let mut recipients = HashSet::new();
        ensure!(
            config
                .recipients
                .iter()
                .all(|address| mailbox(address) && recipients.insert(address.to_ascii_lowercase())),
            "SMTP 收件地址无效或重复"
        );
        Ok(config)
    }

    fn port(&self) -> u16 {
        self.port
            .unwrap_or(if self.mode == Mode::Tls { 465 } else { 587 })
    }
}

fn valid_credential(input: &str, limit: usize) -> bool {
    !input.is_empty() && input.len() <= limit && !input.chars().any(char::is_control)
}

fn mailbox(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && domain.contains('.')
        && domain.is_ascii()
        && server_name(domain).is_ok_and(|normal| normal.eq_ignore_ascii_case(domain))
        && local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_{|}~".contains(&v))
        })
}

pub(super) async fn send(
    destination: &Destination,
    config: &Settings,
    notice: &Notice<'_>,
    progress: &mut SmtpProgress,
    budget: Duration,
) -> SendResult {
    let mut submission_started = false;
    let attempt = send_mail(
        destination,
        config,
        notice,
        progress,
        &mut submission_started,
    );
    match timeout(budget, attempt).await {
        Ok(Ok(result) | Err(result)) => result,
        Err(_) if submission_started => SendResult::Uncertain("smtp_attempt_timeout"),
        Err(_) => SendResult::Retry("smtp_attempt_timeout", None),
    }
}

async fn send_mail(
    destination: &Destination,
    config: &Settings,
    notice: &Notice<'_>,
    progress: &mut SmtpProgress,
    submission_started: &mut bool,
) -> Result<SendResult, SendResult> {
    let mut connection = connect(destination, config).await?;
    let ehlo = connection.command(b"EHLO tunnel.invalid\r\n").await?;
    ehlo.expect(250, "smtp_ehlo_rejected")?;
    if let (Some(username), Some(password)) = (&config.username, &config.password) {
        if !ehlo.supports_auth_plain() {
            return Err(SendResult::Failed("smtp_auth_unsupported"));
        }
        let login = STANDARD.encode(format!("\0{username}\0{password}"));
        connection
            .command(format!("AUTH PLAIN {login}\r\n").as_bytes())
            .await?
            .expect(235, "smtp_auth_rejected")?;
    }
    connection
        .command(format!("MAIL FROM:<{}>\r\n", config.sender).as_bytes())
        .await?
        .expect(250, "smtp_sender_rejected")?;
    let mut accepted = Vec::with_capacity(config.recipients.len());
    let mut accepted_now = 0_i64;
    let all = (1_i64 << config.recipients.len()) - 1;
    for (position, address) in config.recipients.iter().enumerate() {
        let recipient = 1_i64 << position;
        if (progress.accepted | progress.refused) & recipient != 0 {
            continue;
        }
        match connection
            .command(format!("RCPT TO:<{address}>\r\n").as_bytes())
            .await?
            .code()
        {
            250..=252 => {
                accepted.push(address.as_str());
                accepted_now |= recipient;
            }
            400..=499 => {}
            _ => progress.refused |= recipient,
        }
    }
    if !accepted.is_empty() {
        let message = message(config, notice, &accepted)?;
        connection
            .command(b"DATA\r\n")
            .await?
            .expect(354, "smtp_data_rejected")?;
        // 只有开始发送邮件正文后，超时才可能留下无法确认的提交结果
        *submission_started = true;
        let response = connection.submit(&message).await?;
        response.expect(250, "smtp_submission_rejected")?;
        progress.accepted |= accepted_now;
    }
    Ok(if (progress.accepted | progress.refused) != all {
        SendResult::Retry("smtp_recipients_temporary_failure", None)
    } else if progress.accepted == all {
        SendResult::Success
    } else if progress.accepted == 0 {
        SendResult::Failed("smtp_recipients_rejected")
    } else {
        SendResult::Failed("smtp_partial_acceptance")
    })
}

async fn connect(
    destination: &Destination,
    config: &Settings,
) -> Result<Connection<TlsStream<TcpStream>>, SendResult> {
    let socket = destination
        .tcp(&config.host, config.port(), false)
        .await
        .map_err(|error| error.delivery())?;
    if config.mode == Mode::Tls {
        let socket = destination
            .secure(&config.host, socket)
            .await
            .map_err(|error| error.delivery())?;
        let mut connection = Connection::new(socket);
        connection
            .reply()
            .await?
            .expect(220, "smtp_greeting_rejected")?;
        return Ok(connection);
    }
    let mut connection = Connection::new(socket);
    connection
        .reply()
        .await?
        .expect(220, "smtp_greeting_rejected")?;
    let ehlo: Reply = connection.command(b"EHLO tunnel.invalid\r\n").await?;
    ehlo.expect(250, "smtp_ehlo_rejected")?;
    if !ehlo.supports_starttls() {
        return Err(SendResult::Failed("smtp_starttls_unavailable"));
    }
    connection
        .command(b"STARTTLS\r\n")
        .await?
        .expect(220, "smtp_starttls_rejected")?;
    let socket = connection.into_inner()?;
    let socket = destination
        .secure(&config.host, socket)
        .await
        .map_err(|error| error.delivery())?;
    Ok(Connection::new(socket))
}

fn message(
    config: &Settings,
    notice: &Notice<'_>,
    accepted: &[&str],
) -> Result<Vec<u8>, SendResult> {
    if notice.title.len() > 192
        || notice.body.len() > 8192
        || !notice
            .id
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || v == b'-')
    {
        return Err(SendResult::Failed("invalid_message"));
    }
    let mut result = format!(
        "From: <{}>\r\nTo: {}\r\nMessage-ID: <{}@tunnel.invalid>\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\nDate: {}\r\nSubject:",
        config.sender,
        accepted.iter().map(|address| format!("<{address}>")).collect::<Vec<_>>().join(",\r\n "),
        notice.id,
        httpdate::fmt_http_date(std::time::SystemTime::now()).replace(" GMT", " +0000"),
    ).into_bytes();
    let mut offset = 0;
    while offset < notice.title.len() {
        let mut end = (offset + 42).min(notice.title.len());
        while !notice.title.is_char_boundary(end) {
            end -= 1;
        }
        let encoded = STANDARD.encode(&notice.title.as_bytes()[offset..end]);
        if offset == 0 {
            result.push(b' ');
        } else {
            result.extend_from_slice(b"\r\n ");
        }
        result.extend_from_slice(format!("=?UTF-8?B?{encoded}?=").as_bytes());
        offset = end;
    }
    result.extend_from_slice(b"\r\n\r\n");
    let text = format!(
        "{}\r\n",
        notice.body.replace("\r\n", "\n").replace('\n', "\r\n")
    );
    let encoded = STANDARD.encode(text.as_bytes());
    for line in encoded.as_bytes().chunks(76) {
        result.extend_from_slice(line);
        result.extend_from_slice(b"\r\n");
    }
    result.extend_from_slice(b".\r\n");
    Ok(result)
}
