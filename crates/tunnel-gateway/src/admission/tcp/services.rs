//! 按业务协议解析数据库和消息服务的首个请求，后续粘连的字节不参与判定。
//!
//! 创建时间：2026-12-30T13:00:04+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::Decision;

mod cache;
mod database;
mod messaging;
mod mongo;

/// 单次只解析一个首包，长度限制与入口接收缓冲区一致。
const LIMIT: usize = 64 * 1024;

pub(super) fn classify(name: &str, data: &[u8], previous: usize) -> Decision {
    if previous > data.len() || data.len() > LIMIT {
        return Decision::Reject;
    }
    let decision = match name {
        "redis" => cache::redis(data),
        "postgresql" => framed(data, 8, true, database::postgres),
        "mongodb" => mongo::classify(data),
        "mssql" => database::prelogin(data),
        "amqp" => messaging::amqp(data),
        "kafka" => framed(data, 10, false, messaging::kafka),
        "memcached" => cache::memcached(data),
        "zookeeper" => framed(data, 28, false, messaging::zookeeper),
        "cassandra" => database::cassandra(data),
        "stomp" => messaging::stomp(data, previous),
        _ => Decision::Reject,
    };
    match decision {
        Decision::NeedMore if data.len() == LIMIT => Decision::Reject,
        _ => decision,
    }
}

/// 处理四字节大端长度，区分 PostgreSQL 包含长度字段和其他协议仅计算正文的约定。
fn framed(data: &[u8], min: usize, inclusive: bool, valid: fn(&[u8]) -> bool) -> Decision {
    if data.first().is_some_and(|&first| first != 0) {
        return Decision::Reject;
    }
    let Some(length) = be32(data) else {
        return Decision::NeedMore;
    };
    let header = if inclusive { 0 } else { 4 };
    if !(min..=LIMIT - header).contains(&length) {
        return Decision::Reject;
    }
    let end = length + header;
    data.get(4..end)
        .map_or(Decision::NeedMore, |body| verdict(valid(body)))
}

fn verdict(valid: bool) -> Decision {
    if valid {
        Decision::Accept
    } else {
        Decision::Reject
    }
}

fn be16(data: &[u8]) -> Option<usize> {
    Some(u16::from_be_bytes(*data.first_chunk()?).into())
}

fn be32(data: &[u8]) -> Option<usize> {
    usize::try_from(u32::from_be_bytes(*data.first_chunk()?)).ok()
}

/// 读取带两字节长度的非空 UTF-8 字符串，调用方只传入已收齐的报文。
fn text<'a>(data: &mut &'a [u8]) -> Option<&'a str> {
    let length = be16(data)?;
    data.split_off(..2)?;
    let value = std::str::from_utf8(data.split_off(..length)?).ok()?;
    (!value.is_empty() && !value.contains('\0')).then_some(value)
}
