//! 识别 XMPP 的 XML 声明与首个流起始标签。
//!
//! 创建时间：2026-12-30T13:04:45+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, complete};

/// 只增量搜索标签结束位置，第一条业务消息不参与识别。
pub(super) fn stream(data: &[u8], previous: usize) -> Decision {
    let first = data[..data.len().min(64)].trim_ascii_start();
    if ![b"<?xml".as_slice(), b"<stream:stream"]
        .iter()
        .any(|prefix| first.starts_with(prefix) || prefix.starts_with(first))
    {
        return Decision::Reject;
    }
    for index in previous..data.len() {
        if data[index] != b'>' {
            continue;
        }
        let Ok(head) = std::str::from_utf8(&data[..index]) else {
            return Decision::Reject;
        };
        let mut tag = head.trim_ascii_start();
        if let Some(rest) = tag.strip_prefix("<?xml") {
            let (decl, tail) = rest.split_once('>').unwrap_or((rest, ""));
            if !declaration(decl) {
                return Decision::Reject;
            }
            if rest.len() == decl.len() {
                continue;
            }
            tag = tail.trim_ascii_start();
        }
        return complete(opening(tag).is_some());
    }
    Decision::NeedMore
}

/// XMPP 流仅允许 XML 1.0 和 UTF-8 编码。
fn declaration(data: &str) -> bool {
    let Some(mut attrs) = data.strip_suffix('?') else {
        return false;
    };
    if attribute(&mut attrs) != Some(("version", "1.0")) {
        return false;
    }
    if !attrs.trim_ascii().is_empty() {
        let Some(("encoding", encoding)) = attribute(&mut attrs) else {
            return false;
        };
        if !encoding.eq_ignore_ascii_case("UTF-8") {
            return false;
        }
    }
    attrs.trim_ascii().is_empty()
}

/// 必须同时出现 XMPP 流命名空间与业务命名空间，拒绝重复属性和自闭合标签。
fn opening(tag: &str) -> Option<()> {
    let mut attrs = tag.strip_prefix("<stream:stream")?.trim_ascii_end();
    let mut names = [""; 32];
    let mut stream = false;
    let mut jabber = false;
    for index in 0..names.len() {
        if attrs.is_empty() {
            break;
        }
        let (name, value) = attribute(&mut attrs)?;
        if names[..index].contains(&name) {
            return None;
        }
        names[index] = name;
        match name {
            "xmlns:stream" => stream = value == "http://etherx.jabber.org/streams",
            "xmlns" => {
                jabber = matches!(
                    value,
                    "jabber:client"
                        | "jabber:server"
                        | "jabber:component:accept"
                        | "jabber:component:connect"
                )
            }
            "version" if value != "1.0" => return None,
            _ => {}
        }
    }
    (attrs.is_empty() && stream && jabber).then_some(())
}

/// 按属性边界读取引号包围的值，避免将值中的伪造命名空间作为独立声明。
fn attribute<'a>(input: &mut &'a str) -> Option<(&'a str, &'a str)> {
    let data = input.trim_ascii_start();
    if data.len() == input.len() {
        return None;
    }
    let (key, rest) = data.split_once('=')?;
    let key = key.trim_ascii_end();
    if !key.as_bytes().first()?.is_ascii_alphabetic()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
    {
        return None;
    }
    let rest = rest.trim_ascii_start();
    let quote = rest.chars().next()?;
    if !matches!(quote, '"' | '\'') {
        return None;
    }
    let (value, tail) = rest[1..].split_once(quote)?;
    if value.contains('<') || value.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    *input = tail;
    Some((key, value))
}
