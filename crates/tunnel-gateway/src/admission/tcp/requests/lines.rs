//! 按长度前缀或行边界识别 Git 原生传输、IRC 注册和 rsync 客户端握手。
//!
//! 创建时间：2026-12-30T13:09:00+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, complete};

/// Git pkt-line 的四个十六进制字符表示包含长度字段在内的总长度。
pub(super) fn git(data: &[u8]) -> Decision {
    if !data.iter().take(4).all(u8::is_ascii_hexdigit) {
        return Decision::Reject;
    }
    let Some(length) = data.get(..4) else {
        return Decision::NeedMore;
    };
    let Some(size) = std::str::from_utf8(length)
        .ok()
        .and_then(|s| usize::from_str_radix(s, 16).ok())
    else {
        return Decision::Reject;
    };
    if !(22..=65520).contains(&size) {
        return Decision::Reject;
    }
    let payload = &data[4..data.len().min(size)];
    let commands: &[&[u8]] = &[
        b"git-upload-pack ",
        b"git-receive-pack ",
        b"git-upload-archive ",
    ];
    if !commands
        .iter()
        .any(|c| c.starts_with(payload) || payload.starts_with(c))
    {
        return Decision::Reject;
    }
    let Some(body) = data.get(4..size) else {
        return Decision::NeedMore;
    };
    complete(git_request(body))
}

/// 校验仓库路径、可选主机以及以空字段分隔的协议参数。
fn git_request(body: &[u8]) -> bool {
    let Some(bytes) = body.strip_suffix(&[0]) else {
        return false;
    };
    let mut parts = bytes.split(|&b| b == 0);
    let Some(path) = parts
        .next()
        .and_then(|first| first.splitn(2, |&b| b == b' ').nth(1))
    else {
        return false;
    };
    if !matches!(path.first(), Some(b'/' | b'~')) || path.iter().any(u8::is_ascii_control) {
        return false;
    }
    let mut extra = false;
    let mut host = false;
    for field in parts {
        if field.is_empty() && !extra {
            extra = true;
        } else if field.is_empty() || !field.iter().all(u8::is_ascii_graphic) {
            return false;
        } else if !extra {
            if host || !field.starts_with(b"host=") || field.len() <= 5 {
                return false;
            }
            host = true;
        }
    }
    true
}

/// IRC 每行至多 512 字节，允许口令行先于注册行。rsync 只接收客户端主动握手。
pub(super) fn classify(name: &str, data: &[u8], previous: usize) -> Decision {
    let rsync = name == "rsync";
    if rsync {
        if !b"@RSYNCD: ".starts_with(data) && !data.starts_with(b"@RSYNCD: ") {
            return Decision::Reject;
        }
    } else if ![b"CAP ".as_slice(), b"NICK ", b"USER ", b"PASS "]
        .iter()
        .any(|cmd| {
            let n = cmd.len().min(data.len());
            cmd[..n].eq_ignore_ascii_case(&data[..n])
        })
    {
        return Decision::Reject;
    }
    let limit = if rsync { 256 } else { 1024 };
    // 只在新增数据包含行结束符时解析，避免反复扫描长行。
    if !data[previous..].contains(&b'\n') {
        return if data.len() >= limit {
            Decision::Reject
        } else {
            Decision::NeedMore
        };
    }
    let mut lines = data.split_inclusive(|&b| b == b'\n');
    let Some(first) = lines.next() else {
        return Decision::Reject;
    };
    if rsync {
        return complete(first.len() <= limit && greeting(first));
    }
    let Some((cmd, arg)) = command(first) else {
        return Decision::Reject;
    };
    // 单独的 PASS 也可能属于 FTP，必须等到出现 IRC 独有注册结构。
    if cmd.eq_ignore_ascii_case("PASS") {
        let Some(second) = lines.next() else {
            return Decision::NeedMore;
        };
        if !second.ends_with(b"\n") && second.len() < 512 {
            return Decision::NeedMore;
        }
        return complete(command(second).is_some_and(|(cmd, arg)| registration(cmd, arg)));
    }
    complete(registration(cmd, arg))
}

/// 解析带 CRLF 终止的 IRC 命令及非空参数。
fn command(line: &[u8]) -> Option<(&str, &str)> {
    if line.len() > 512 {
        return None;
    }
    let line = std::str::from_utf8(line.strip_suffix(b"\r\n")?).ok()?;
    let (cmd, args) = line.split_once(' ')?;
    let args = args.trim_start_matches(' ');
    (!args.is_empty() && !args.contains(['\r', '\0'])).then_some((cmd, args))
}

/// 检查 IRCv3 能力协商、昵称或四段用户注册参数。
fn registration(cmd: &str, args: &str) -> bool {
    if cmd.eq_ignore_ascii_case("CAP") {
        return ["LS", "LS 301", "LS 302"]
            .iter()
            .any(|v| args.eq_ignore_ascii_case(v));
    }
    if cmd.eq_ignore_ascii_case("NICK") {
        let nick = args.strip_prefix(':').unwrap_or(args);
        return !nick.is_empty()
            && !nick.starts_with(['#', '&', ':'])
            && !nick.contains([' ', ',', '!', '@']);
    }
    cmd.eq_ignore_ascii_case("USER")
        && args
            .split_once(" :")
            .is_some_and(|(user, _)| user.split_ascii_whitespace().count() == 3)
}

/// 校验 rsync 协议版本及可选的摘要算法名称列表。
fn greeting(line: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    let Some(tail) = text.strip_prefix("@RSYNCD: ") else {
        return false;
    };
    let mut tokens = tail.split_ascii_whitespace();
    let Some(version) = tokens.next() else {
        return false;
    };
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    major.parse::<u8>().is_ok_and(|v| (20..=40).contains(&v))
        && minor.parse::<u8>().is_ok()
        && tokens.all(|name| name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
