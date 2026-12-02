//! HTML 仅接收安全的邮件排版元素，变量只允许出现在文本中。

use anyhow::{Result, ensure};

pub(super) fn validate_html(value: &str) -> Result<()> {
    let mut rest = value;
    let mut open = Vec::new();
    while let Some((_, markup)) = rest.split_once('<') {
        let Some((tag, next)) = markup.split_once('>') else {
            anyhow::bail!("邮件模板包含不完整的 HTML 标签");
        };
        let (closing, tag) = tag
            .strip_prefix('/')
            .map_or((false, tag), |name| (true, name));
        match tag {
            "br" | "br/" | "br /" | "hr" | "hr/" | "hr /" if !closing => {}
            "b" | "blockquote" | "code" | "div" | "em" | "h1" | "h2" | "h3" | "i" | "li" | "ol"
            | "p" | "pre" | "span" | "strong" | "table" | "tbody" | "td" | "th" | "thead"
            | "tr" | "u" | "ul" => {
                if closing {
                    ensure!(open.pop() == Some(tag), "邮件模板的 HTML 标签未正确闭合");
                } else {
                    open.push(tag);
                }
            }
            _ => anyhow::bail!("邮件模板仅支持无属性的安全 HTML 排版标签"),
        }
        rest = next;
    }
    ensure!(open.is_empty(), "邮件模板的 HTML 标签未正确闭合");
    Ok(())
}

pub(super) fn escape_html(value: &str, limit: usize) -> String {
    let mut output = String::with_capacity(value.len().min(limit));
    for ch in value.chars() {
        let mut buffer = [0; 4];
        let text = html_char(ch).unwrap_or_else(|| ch.encode_utf8(&mut buffer));
        if output.len() + text.len() > limit {
            break;
        }
        output.push_str(text);
    }
    output
}

pub(super) fn html_char(ch: char) -> Option<&'static str> {
    match ch {
        '&' => Some("&amp;"),
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        '"' => Some("&quot;"),
        '\'' => Some("&#39;"),
        '\n' => Some("<br>"),
        _ => None,
    }
}

pub(super) fn markdown_char(ch: char, original: &str) -> (&str, &str, usize) {
    match ch {
        '<' => ("", "＜", 3),
        '>' => ("", "＞", 3),
        '&' => ("", "＆", 3),
        '@' => ("", "＠", 3),
        ':' => ("", "：", 3),
        '\\' | '\x60' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '.'
        | '!' | '|' | '~' => ("\\", original, original.len() + 1),
        _ => ("", original, original.len()),
    }
}
