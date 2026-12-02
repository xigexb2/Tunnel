//! 从显式业务摘要替换纯文本变量，渲染过程中只解析模板原文。

mod catalog;

use crate::Notice;
use anyhow::{Result, bail, ensure};
pub use catalog::{SCENARIOS, built_in_template, scenario_title};
use tunnel_storage::notifications::{ChannelTemplate, NotificationMessage};

pub const TITLE_BYTES: usize = 192;

pub const VARIABLES: &[(&str, &str)] = &[
    ("title", "场景标题"),
    ("body", "事件摘要（仅正文）"),
    ("resource", "资源标识"),
    ("event_type", "场景类型"),
    ("severity", "告警级别"),
    ("delivery_id", "投递标识"),
];

pub fn body_bytes(kind: &str) -> usize {
    if matches!(kind, "dingtalk" | "wecom") {
        1024
    } else {
        4096
    }
}

pub fn validate_template(kind: &str, title: &str, body: &str) -> Result<()> {
    ensure!(!title.trim().is_empty(), "模板标题不能为空");
    ensure!(
        title.len() <= TITLE_BYTES && body.len() <= body_bytes(kind),
        "模板已超过长度限制"
    );
    ensure!(!title.chars().any(disallowed), "模板标题须为单行纯文本");
    ensure!(
        !body
            .chars()
            .any(|ch| disallowed(ch) && ch != '\n' && ch != '\t'),
        "模板正文包含不支持的字符"
    );
    render(title, None, TITLE_BYTES, true)?;
    render(body, None, body_bytes(kind), false)?;
    Ok(())
}

pub fn render_sample(
    kind: &str,
    title: &str,
    body: &str,
    message: &NotificationMessage,
) -> Result<(String, String)> {
    validate_template(kind, title, body)?;
    render_selected(
        kind,
        title,
        body,
        &Notice {
            id: "00000000-0000-4000-8000-000000000000",
            title: &message.title,
            body: &message.body,
            resource: &message.resource,
            event_type: &message.event_type,
            severity: &message.severity,
        },
    )
}

pub(super) fn render_notice(
    kind: &str,
    phase: &str,
    notice: &Notice<'_>,
    custom: Option<&ChannelTemplate>,
) -> Result<(String, String)> {
    if let Some(template) = custom {
        render_selected(kind, &template.title, &template.body, notice)
    } else if let Some((title, body)) = built_in_template(kind, notice.event_type, phase) {
        render_selected(kind, &title, &body, notice)
    } else {
        let mut title = String::new();
        let mut body = String::new();
        append(&mut title, notice.title, TITLE_BYTES, true);
        append(&mut body, notice.body, body_bytes(kind), false);
        ensure!(!title.trim().is_empty(), "通知标题为空");
        Ok((title, body))
    }
}

fn render_selected(
    kind: &str,
    title: &str,
    body: &str,
    notice: &Notice<'_>,
) -> Result<(String, String)> {
    let title = render(title, Some(notice), TITLE_BYTES, true)?;
    let body = render(body, Some(notice), body_bytes(kind), false)?;
    ensure!(!title.trim().is_empty(), "模板渲染后的标题为空");
    Ok((title, body))
}

fn disallowed(ch: char) -> bool {
    ch.is_control()
        || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn render(
    template: &str,
    notice: Option<&Notice<'_>>,
    limit: usize,
    subject: bool,
) -> Result<String> {
    let mut output = String::new();
    let mut rest = template;
    let mut truncated = false;
    while let Some((literal, field)) = rest.split_once("{{") {
        ensure!(!literal.contains("}}"), "模板含多余的变量结束符");
        let Some((name, remaining)) = field.split_once("}}") else {
            bail!("模板变量缺少结束符")
        };
        let value = match name {
            "title" => notice.map(|n| n.title),
            "body" if !subject => notice.map(|n| n.body),
            "resource" => notice.map(|n| n.resource),
            "event_type" => notice.map(|n| n.event_type),
            "severity" => notice.map(|n| n.severity),
            "delivery_id" => notice.map(|n| n.id),
            "body" => bail!("模板标题不能使用正文变量"),
            _ => bail!("模板含未知变量"),
        };
        if notice.is_some() && !truncated {
            truncated = !append(&mut output, literal, limit, subject)
                || !append(&mut output, value.unwrap_or_default(), limit, subject);
        }
        rest = remaining;
    }
    ensure!(!rest.contains("}}"), "模板含多余的变量结束符");
    if notice.is_some() && !truncated {
        append(&mut output, rest, limit, subject);
    }
    Ok(output)
}

/// 返回输入是否完整写入，长度不足时保留有效 UTF-8 前缀
fn append(output: &mut String, input: &str, limit: usize, subject: bool) -> bool {
    for raw in input.chars() {
        let ch = if disallowed(raw) && (subject || !matches!(raw, '\n' | '\t')) {
            ' '
        } else {
            raw
        };
        if output.len() + ch.len_utf8() > limit {
            return false;
        }
        output.push(ch);
    }
    true
}
