//! 按渠道格式渲染通知，只允许替换经批准的业务摘要字段。

mod catalog;
mod email_layout;
mod markup;
mod webhook;

use crate::Notice;
use anyhow::{Result, bail, ensure};
pub use catalog::{SCENARIOS, built_in_template, scenario_title};
pub use email_layout::MAX_RENDERED_BYTES as MAX_EMAIL_MESSAGE_BYTES;
use std::borrow::Cow;
use tunnel_storage::notifications::{ChannelTemplate, NotificationMessage};

pub const TITLE_BYTES: usize = 192;
pub const VARIABLES: &[(&str, &str)] = &[
    ("title", "场景标题"),
    ("body", "事件摘要（仅正文）"),
    ("resource", "资源标识"),
    ("event_type", "场景类型"),
    ("severity", "告警级别"),
    ("severity_label", "告警级别中文名称"),
    ("delivery_id", "投递标识"),
];

pub fn body_format(kind: &str) -> &'static str {
    match kind {
        "email" | "smtp" => "html",
        "webhook" => "json",
        _ => "markdown",
    }
}

pub fn body_bytes(kind: &str) -> usize {
    match kind {
        "dingtalk" | "wecom" => 1024,
        "email" | "smtp" | "webhook" => 8192,
        _ => 4096,
    }
}

/// 将旧版的文本正文展示为可编辑的渠道格式，保留原模板的变量。
pub fn editable_body<'a>(kind: &str, title: &str, body: &'a str) -> Cow<'a, str> {
    match body_format(kind) {
        "json" if !webhook::is_object(body) => Cow::Owned(webhook::from_text(title, body)),
        "html" if !body.trim_start().starts_with('<') || markup::validate_html(body).is_err() => {
            Cow::Owned(format!(
                "<pre>{}</pre>",
                markup::escape_html(body, usize::MAX)
            ))
        }
        _ => Cow::Borrowed(body),
    }
}

pub fn render_sample(
    kind: &str,
    title: &str,
    body: &str,
    message: &NotificationMessage,
) -> Result<(String, String)> {
    ensure!(!title.trim().is_empty(), "模板标题不能为空");
    ensure!(
        title.len() <= TITLE_BYTES && body.len() <= body_bytes(kind),
        "模板已超过长度限制"
    );
    ensure!(!title.chars().any(disallowed), "模板标题须为单行纯文本");
    ensure!(
        !body
            .chars()
            .any(|ch| disallowed(ch) && !matches!(ch, '\n' | '\t')),
        "模板正文包含不支持的字符"
    );
    let body = if body_format(kind) == "html" && !body.trim_start().starts_with('<') {
        editable_body(kind, title, body)
    } else {
        Cow::Borrowed(body)
    };
    render_selected(
        kind,
        message.phase.as_deref().unwrap_or("fault"),
        title,
        &body,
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
        let body = editable_body(kind, &template.title, &template.body);
        if body_format(kind) == "html"
            && body.len() > body_bytes(kind)
            && matches!(body, Cow::Owned(_))
        {
            // 旧版文本经实体转义后可能增长，保留已有模板并在格式化时限制输出。
            let title = render_title(&template.title, notice)?;
            let text = bounded(
                &template.body,
                notice,
                body_bytes(kind),
                false,
                Encoding::Text,
            )?;
            let text =
                markup::escape_html(&text, body_bytes(kind).saturating_sub("<pre></pre>".len()));
            return Ok((
                title,
                email_layout::render(&format!("<pre>{text}</pre>"), phase, notice.severity),
            ));
        }
        return render_selected(kind, phase, &template.title, &body, notice);
    }
    if let Some((title, body)) = built_in_template(kind, notice.event_type, phase) {
        return render_selected(kind, phase, &title, &body, notice);
    }
    let body = editable_body(kind, "{{title}}", "{{body}}");
    render_selected(kind, phase, "{{title}}", &body, notice)
}

fn render_selected(
    kind: &str,
    phase: &str,
    title: &str,
    body: &str,
    notice: &Notice<'_>,
) -> Result<(String, String)> {
    let title = render_title(title, notice)?;
    let limit = body_bytes(kind);
    let body = match body_format(kind) {
        "json" => webhook::render(body, notice, limit)?,
        "html" => {
            markup::validate_html(body)?;
            let fragment = bounded(body, notice, limit, false, Encoding::Html)?;
            email_layout::render(&fragment, phase, notice.severity)
        }
        _ => bounded(body, notice, limit, false, Encoding::Markdown)?,
    };
    Ok((title, body))
}

fn render_title(template: &str, notice: &Notice<'_>) -> Result<String> {
    let mut budget = TITLE_BYTES;
    let title = interpolate(template, notice, &mut budget, true, Encoding::Text)?;
    ensure!(!title.trim().is_empty(), "模板渲染后的标题为空");
    Ok(title)
}

#[derive(Clone, Copy)]
enum Encoding {
    Text,
    Markdown,
    Html,
    JsonString,
}

fn disallowed(ch: char) -> bool {
    ch.is_control()
        || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

// 解析只发生在模板原文上，变量内容不会当成模板再次解析。
fn parts<'a>(template: &'a str, mut append: impl FnMut(&'a str, bool) -> Result<()>) -> Result<()> {
    let mut rest = template;
    while let Some((literal, field)) = rest.split_once("{{") {
        ensure!(!literal.contains("}}"), "模板含多余的变量结束符");
        let Some((name, remaining)) = field.split_once("}}") else {
            bail!("模板变量缺少结束符");
        };
        append(literal, false)?;
        append(name, true)?;
        rest = remaining;
    }
    ensure!(!rest.contains("}}"), "模板含多余的变量结束符");
    append(rest, false)
}

fn bounded(
    template: &str,
    notice: &Notice<'_>,
    limit: usize,
    subject: bool,
    encoding: Encoding,
) -> Result<String> {
    let mut literal_len = 0;
    parts(template, |part, variable| {
        if !variable {
            literal_len += part.len();
        }
        Ok(())
    })?;
    ensure!(literal_len <= limit, "模板已超过长度限制");
    interpolate(
        template,
        notice,
        &mut (limit - literal_len),
        subject,
        encoding,
    )
}

// 字节预算仅消耗在变量上，模板原有的 HTML 标签和固定文字始终完整。
fn interpolate(
    template: &str,
    notice: &Notice<'_>,
    budget: &mut usize,
    subject: bool,
    encoding: Encoding,
) -> Result<String> {
    let mut output = String::with_capacity(template.len());
    parts(template, |part, variable| {
        if !variable {
            if subject {
                let end = part.floor_char_boundary((*budget).min(part.len()));
                output.push_str(&part[..end]);
                *budget = if end == part.len() { *budget - end } else { 0 };
            } else {
                output.push_str(part);
            }
            return Ok(());
        }
        let value = match part {
            "title" => notice.title,
            "body" if !subject => notice.body,
            "resource" => notice.resource,
            "event_type" => notice.event_type,
            "severity" => notice.severity,
            "severity_label" => match notice.severity {
                "critical" => "严重",
                "warning" => "警告",
                "info" => "信息",
                value => value,
            },
            "delivery_id" => notice.id,
            "body" => bail!("模板标题不能使用正文变量"),
            _ => bail!("模板含未知变量"),
        };
        for raw in value.chars() {
            let ch = if disallowed(raw) && (subject || !matches!(raw, '\n' | '\t')) {
                ' '
            } else {
                raw
            };
            let mut buffer = [0; 4];
            let original = ch.encode_utf8(&mut buffer);
            let (prefix, suffix, bytes) = match encoding {
                Encoding::Markdown => markup::markdown_char(ch, original),
                Encoding::Html => {
                    let value = markup::html_char(ch).unwrap_or(original);
                    ("", value, value.len())
                }
                Encoding::JsonString if matches!(ch, '"' | '\\' | '\n' | '\t') => {
                    ("", &*original, 2)
                }
                _ => ("", &*original, original.len()),
            };
            if bytes > *budget {
                if subject {
                    *budget = 0;
                }
                break;
            }
            *budget -= bytes;
            output.push_str(prefix);
            output.push_str(suffix);
        }
        Ok(())
    })?;
    Ok(output)
}
