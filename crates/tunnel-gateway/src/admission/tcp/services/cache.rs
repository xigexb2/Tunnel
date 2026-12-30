//! 校验 Redis RESP 请求与 Memcached 文本、二进制请求。
//!
//! 创建时间：2026-12-30T13:02:47+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, LIMIT, be16, be32, verdict};

pub(super) fn redis(data: &[u8]) -> Decision {
    if !data.starts_with(b"*") {
        // 仅允许无歧义的内联探活命令，避免与 Memcached 的文本读写命令混淆。
        let n = data.len().min(6);
        return if !data[..n].eq_ignore_ascii_case(&b"PING\r\n"[..n]) {
            Decision::Reject
        } else if n < 6 {
            Decision::NeedMore
        } else {
            Decision::Accept
        };
    }
    match redis_array(data) {
        Ok(()) => Decision::Accept,
        Err(decision) => decision,
    }
}

/// 限定首条命令的参数数量，二进制参数按长度跳过，逐字节到达时无需重扫参数内容。
fn redis_array(data: &[u8]) -> Result<(), Decision> {
    let mut cursor = 0;
    let count = number(data, &mut cursor, b'*')?;
    if !(1..=128).contains(&count) {
        return Err(Decision::Reject);
    }
    for index in 0..count {
        let length = number(data, &mut cursor, b'$')?;
        let end = cursor + length;
        if end + 2 > LIMIT || (index == 0 && !(1..=32).contains(&length)) {
            return Err(Decision::Reject);
        }
        if data.get(end..end + 2).ok_or(Decision::NeedMore)? != b"\r\n" {
            return Err(Decision::Reject);
        }
        if index == 0 && !redis_command(&data[cursor..end], count) {
            return Err(Decision::Reject);
        }
        cursor = end + 2;
    }
    Ok(())
}

fn number(data: &[u8], cursor: &mut usize, marker: u8) -> Result<usize, Decision> {
    if *data.get(*cursor).ok_or(Decision::NeedMore)? != marker {
        return Err(Decision::Reject);
    }
    *cursor += 1;
    let mut value = 0;
    for digits in 0..=5 {
        match *data.get(*cursor).ok_or(Decision::NeedMore)? {
            digit @ b'0'..=b'9' => {
                value = value * 10 + usize::from(digit - b'0');
                *cursor += 1;
            }
            b'\r' if digits > 0 => {
                if data.get(*cursor + 1).ok_or(Decision::NeedMore)? != &b'\n' {
                    return Err(Decision::Reject);
                }
                *cursor += 2;
                return Ok(value);
            }
            _ => return Err(Decision::Reject),
        }
    }
    Err(Decision::Reject)
}

fn redis_command(name: &[u8], count: usize) -> bool {
    let mut bytes = [0; 32];
    let command = &mut bytes[..name.len()];
    command.copy_from_slice(name);
    command.make_ascii_uppercase();
    match &*command {
        b"PING" | b"INFO" => count <= 2,
        b"AUTH" => matches!(count, 2 | 3),
        b"HELLO" | b"COMMAND" => true,
        b"CLIENT" | b"CONFIG" | b"CLUSTER" | b"SENTINEL" | b"ACL" | b"SUBSCRIBE"
        | b"PSUBSCRIBE" | b"DEL" | b"EXISTS" | b"MGET" | b"SCAN" => count >= 2,
        b"GET" | b"SELECT" | b"ECHO" | b"INCR" | b"DECR" | b"HGETALL" | b"KEYS" | b"TTL"
        | b"TYPE" => count == 2,
        b"SET" | b"LPUSH" | b"RPUSH" | b"HMGET" | b"EVAL" | b"EVALSHA" => count >= 3,
        b"SETEX" | b"PSETEX" => count == 4,
        b"HSET" => count >= 4 && count.is_multiple_of(2),
        b"MSET" => count >= 3 && !count.is_multiple_of(2),
        b"HGET" | b"PUBLISH" | b"EXPIRE" => count == 3,
        b"READONLY" | b"READWRITE" | b"ROLE" | b"DBSIZE" | b"MULTI" | b"TIME" => count == 1,
        _ => false,
    }
}

pub(super) fn memcached(data: &[u8]) -> Decision {
    match data.first() {
        None => Decision::NeedMore,
        Some(0x80) => binary(data),
        Some(b'a'..=b'z') => ascii(data),
        _ => Decision::Reject,
    }
}

/// 只允许常用请求操作码，分别约束附加字段、键、值的长度。
fn binary(data: &[u8]) -> Decision {
    let Some(header) = data.first_chunk::<24>() else {
        return Decision::NeedMore;
    };
    let Some(len) = be32(&header[8..]) else {
        return Decision::Reject;
    };
    let key = be16(&header[2..]).unwrap_or_default();
    let extra = usize::from(header[4]);
    if header[5] != 0 || key > 250 || len < key + extra || len > LIMIT - 24 {
        return Decision::Reject;
    }
    let value = len - key - extra;
    let valid = match header[1] {
        0x00 | 0x04 | 0x09 | 0x0c | 0x0d => extra == 0 && key > 0 && value == 0,
        0x01..=0x03 | 0x11..=0x13 => extra == 8 && key > 0,
        0x05 | 0x06 => extra == 20 && key > 0 && value == 0,
        0x0a | 0x0b | 0x20 => len == 0,
        0x10 => extra == 0 && value == 0,
        0x21 => extra == 0 && key > 0,
        _ => false,
    };
    if !valid {
        Decision::Reject
    } else if data.len() < 24 + len {
        Decision::NeedMore
    } else {
        Decision::Accept
    }
}

/// 首行长度受限，存储命令按声明长度判断数据块是否完整，内容可含任意字节。
fn ascii(data: &[u8]) -> Decision {
    let prefix = &data[..data.len().min(1024)];
    let Some(end) = prefix.iter().position(|&b| b == b'\n') else {
        return if prefix.len() == 1024 {
            Decision::Reject
        } else {
            Decision::NeedMore
        };
    };
    let Some(raw) = prefix[..end].strip_suffix(b"\r") else {
        return Decision::Reject;
    };
    let Ok(line) = std::str::from_utf8(raw) else {
        return Decision::Reject;
    };
    let mut fields = line.split(' ');
    let Some(command) = fields.next() else {
        return Decision::Reject;
    };
    match command {
        "version" | "quit" => verdict(fields.next().is_none()),
        "stats" => verdict(fields.all(key)),
        "get" | "gets" => verdict(fields.next().is_some_and(key) && fields.all(key)),
        "delete" => verdict(fields.next().is_some_and(key) && no_reply(fields)),
        "set" | "add" | "replace" | "append" | "prepend" | "cas" => {
            if !fields.next().is_some_and(key)
                || !fields.next().is_some_and(unsigned)
                || !fields.next().is_some_and(unsigned)
            {
                return Decision::Reject;
            }
            let Some(size) = fields.next().and_then(|f| f.parse::<usize>().ok()) else {
                return Decision::Reject;
            };
            if (command == "cas" && !fields.next().is_some_and(unsigned))
                || !no_reply(fields)
                || size > LIMIT - end - 3
            {
                return Decision::Reject;
            }
            let close = end + 1 + size;
            data.get(close..close + 2)
                .map_or(Decision::NeedMore, |suffix| verdict(suffix == b"\r\n"))
        }
        _ => Decision::Reject,
    }
}

fn key(value: &str) -> bool {
    (1..=250).contains(&value.len()) && value.bytes().all(|b| !b.is_ascii_control() && b != b' ')
}

fn unsigned(value: &str) -> bool {
    value.parse::<u64>().is_ok()
}

fn no_reply(mut fields: std::str::Split<'_, char>) -> bool {
    matches!(fields.next(), None | Some("noreply")) && fields.next().is_none()
}
