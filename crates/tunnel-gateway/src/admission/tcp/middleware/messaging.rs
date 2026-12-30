//! 校验 Pulsar 连接命令、RocketMQ 请求头和 NSQ 首条命令。
//!
//! 创建时间：2026-12-30T13:10:06+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{
    Decision, MAX_PREFIX, Parse, be16, be32, byte, check, compact, complete, label, magic, take,
    varint,
};
use serde_json::Value;

fn packet<'a>(data: &mut &'a [u8]) -> Parse<&'a [u8]> {
    let length = be32(data)?;
    check((1..=MAX_PREFIX - 4).contains(&length))?;
    take(data, length)
}

pub(super) fn pulsar(mut data: &[u8]) -> Parse {
    let mut body = packet(&mut data)?;
    check(body.len() >= 11 && be32(&mut body)? == body.len())?;
    complete(base_command(body))
}

/// BaseCommand 必须同时声明 CONNECT 类型和对应的连接子消息，不依赖字段序列化顺序。
fn base_command(mut data: &[u8]) -> Parse {
    let mut kind = false;
    let mut connect = false;
    while !data.is_empty() {
        match varint(&mut data)? {
            8 if !kind => {
                check(varint(&mut data)? == 2)?;
                kind = true;
            }
            18 if !connect => {
                command_connect(compact(&mut data)?)?;
                connect = true;
            }
            _ => return Err(Decision::Reject),
        }
    }
    check(kind && connect)
}

/// 仅解析客户端版本和协议版本，其他字段按 Protobuf 线型跳过，不记录认证数据。
fn command_connect(mut data: &[u8]) -> Parse {
    let mut client = false;
    while !data.is_empty() {
        let field = varint(&mut data)?;
        match field >> 3 {
            0 => return Err(Decision::Reject),
            1 => {
                check(!client && field == 10 && label(compact(&mut data)?))?;
                client = true;
            }
            4 => check(field == 32 && varint(&mut data)? <= u64::from(i32::MAX as u32))?,
            _ => match field & 7 {
                0 => {
                    varint(&mut data)?;
                }
                1 => {
                    take(&mut data, 8)?;
                }
                2 => {
                    compact(&mut data)?;
                }
                5 => {
                    take(&mut data, 4)?;
                }
                _ => return Err(Decision::Reject),
            },
        }
    }
    check(client)
}

pub(super) fn rocketmq(mut data: &[u8]) -> Parse {
    let mut body = packet(&mut data)?;
    check(body.len() > 4)?;
    let marker = be32(&mut body)?;
    let length = marker & 0xffffff;
    check(length > 0 && length <= body.len())?;
    let header = &body[..length];
    match marker >> 24 {
        0 => {
            let json = object(header)?;
            check(
                json["code"]
                    .as_u64()
                    .is_some_and(|v| (1..=65535).contains(&v))
                    && json["version"].as_u64().is_some()
                    && json["language"].as_str().is_some_and(|s| {
                        !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase())
                    })
                    && json["opaque"].as_i64().is_some()
                    && matches!(json["flag"].as_u64(), Some(0 | 2)),
            )
        }
        1 => complete(native_header(header)),
        _ => Err(Decision::Reject),
    }
}

fn native_header(mut data: &[u8]) -> Parse {
    check(be16(&mut data)? != 0 && byte(&mut data)? <= 14)?;
    take(&mut data, 6)?;
    check(matches!(be32(&mut data)?, 0 | 2))?;
    let remark = be32(&mut data)?;
    take(&mut data, remark)?;
    check(be32(&mut data)? == data.len())?;
    while !data.is_empty() {
        let size = be16(&mut data)?;
        check(label(take(&mut data, size)?))?;
        let length = be32(&mut data)?;
        take(&mut data, length)?;
    }
    Ok(())
}

fn object(data: &[u8]) -> Parse<Value> {
    let value: Value = serde_json::from_slice(data).map_err(|_| Decision::Reject)?;
    check(value.is_object())?;
    Ok(value)
}

/// NSQ 的版本前缀之后才是命令行。行长受限，携带数据的命令还需完整的长度和正文。
pub(super) fn nsq(mut data: &[u8]) -> Parse {
    magic(&mut data, b"  V")?;
    let version = byte(&mut data)?;
    check(matches!(version, b'1' | b'2'))?;
    let Some(end) = data[..data.len().min(256)].iter().position(|&b| b == b'\n') else {
        check(data.len() < 256)?;
        return Err(Decision::NeedMore);
    };
    let line = &data[..end];
    data = &data[end + 1..];
    if line == b"IDENTIFY" {
        let body = object(packet(&mut data)?)?;
        return check(body.as_object().is_some_and(|o| !o.is_empty()));
    }
    if version == b'1' {
        return check(line == b"PING");
    }
    let mut fields = line.split(|&b| b == b' ');
    match fields.next() {
        Some(b"SUB") => {
            check(fields.next().is_some_and(topic) && fields.next().is_some_and(topic))?
        }
        Some(b"PUB" | b"MPUB") => {
            check(fields.next().is_some_and(topic))?;
            packet(&mut data)?;
        }
        Some(b"AUTH") => {
            packet(&mut data)?;
        }
        Some(b"NOP") => {}
        _ => return Err(Decision::Reject),
    }
    check(fields.next().is_none())
}

fn topic(value: &[u8]) -> bool {
    let base = value.strip_suffix(b"#ephemeral").unwrap_or(value);
    !base.is_empty()
        && value.len() <= 64
        && base
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
