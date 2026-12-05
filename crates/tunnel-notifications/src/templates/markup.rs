//! HTML 仅接收安全的邮件排版元素，变量只允许出现在文本中。

use anyhow::{Result, ensure};

/// 校验标签白名单和嵌套关系，允许的标签均不带属性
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

/// 返回单个业务字符的 Markdown 转义片段及输出字节数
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
