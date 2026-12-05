//! RFC 5322 邮件头、UTF-8 内容及 SMTP DATA 编码。

use super::{Notice, SendResult, Settings};
use crate::templates::MAX_EMAIL_MESSAGE_BYTES;
use base64::{Engine, engine::general_purpose::STANDARD};

/// 为本轮已接受的收件人生成带固定 Message-ID 的完整 SMTP DATA 内容
pub(super) fn render(
    config: &Settings,
    notice: &Notice<'_>,
    accepted: &[&str],
) -> Result<Vec<u8>, SendResult> {
    if notice.title.len() > 192
        || notice.title.chars().any(char::is_control)
        || notice.body.len() > MAX_EMAIL_MESSAGE_BYTES
        || !notice
            .id
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || v == b'-')
    {
        return Err(SendResult::Failed("invalid_message"));
    }
    let sender = match config.sender_name.as_deref() {
        Some(name) => format!("{} <{}>", encoded_header(name), config.sender),
        None => format!("<{}>", config.sender),
    };
    let reply = config
        .reply_to
        .as_ref()
        .map_or_else(String::new, |address| format!("Reply-To: <{address}>\r\n"));
    let mut result = format!(
        "From: {}\r\n{}To: {}\r\nMessage-ID: <{}@tunnel.invalid>\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\nDate: {}\r\nSubject:",
        sender,
        reply,
        accepted.iter().map(|address| format!("<{address}>")).collect::<Vec<_>>().join(",\r\n "),
        notice.id,
        httpdate::fmt_http_date(std::time::SystemTime::now()).replace(" GMT", " +0000"),
    ).into_bytes();
    result.push(b' ');
    result.extend_from_slice(encoded_header(notice.title).as_bytes());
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

// 按 UTF-8 字符边界分段，确保每个 RFC 2047 编码字长不超过 75 字符
fn encoded_header(value: &str) -> String {
    let mut words = Vec::new();
    let mut offset = 0;
    while offset < value.len() {
        let mut end = (offset + 42).min(value.len());
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        let encoded = STANDARD.encode(&value.as_bytes()[offset..end]);
        words.push(format!("=?UTF-8?B?{encoded}?="));
        offset = end;
    }
    words.join("\r\n ")
}
