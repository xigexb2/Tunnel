//! 识别 PostgreSQL 启动消息、SQL Server 预登录和 Cassandra 原生握手。
//!
//! 创建时间：2026-12-30T13:00:04+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, LIMIT, be16, be32, text, verdict};

/// PostgreSQL 特殊协商请求必须精确匹配长度，普通启动消息必须包含非空用户名。
pub(super) fn postgres(body: &[u8]) -> bool {
    match body {
        [4, 210, 22, 47 | 48] => true,
        [4, 210, 22, 46, cancel @ ..] => cancel.len() == 8 && cancel[..4] != [0; 4],
        [0, 3, 0, 0..=2, fields @ .., 0] => {
            let mut pairs = fields.split_inclusive(|&byte| byte == 0);
            let mut user = false;
            while let Some(key) = pairs.next() {
                let Some(value) = pairs.next() else {
                    return false;
                };
                if key.len() < 2 || !key.ends_with(&[0]) || !value.ends_with(&[0]) {
                    return false;
                }
                if !key[..key.len() - 1]
                    .iter()
                    .all(|&c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                {
                    return false;
                }
                if key == b"user\0" {
                    if user || value.len() == 1 {
                        return false;
                    }
                    user = true;
                }
            }
            user
        }
        _ => false,
    }
}

/// TDS 预登录使用单个完整包，选项偏移从八字节包头之后开始计算。
pub(super) fn prelogin(data: &[u8]) -> Decision {
    if data.first().is_some_and(|&tag| tag != 0x12) {
        return Decision::Reject;
    }
    let Some(header) = data.first_chunk::<8>() else {
        return Decision::NeedMore;
    };
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[1] != 1 || header[4..6] != [0, 0] || header[7] != 0 || length < 20 {
        return Decision::Reject;
    }
    let Some(body) = data.get(8..length) else {
        return Decision::NeedMore;
    };
    verdict(prelogin_options(body).is_some())
}

fn prelogin_options(body: &[u8]) -> Option<()> {
    if body.first()? != &0 {
        return None;
    }
    // VERSION 必须排在首位。后续选项各自至多出现一次，且不能覆盖目录或其他选项。
    let mut ranges = [None; 9];
    let mut table = body;
    loop {
        let token = usize::from(*table.split_off_first()?);
        if token == 255 {
            break;
        }
        let entry = table.split_off(..4)?;
        let start = be16(entry)?;
        let len = be16(&entry[2..])?;
        let end = start.checked_add(len)?;
        let payload = body.get(start..end)?;
        let slot = ranges.get_mut(token)?;
        if slot.is_some() {
            return None;
        }
        *slot = Some((start, end));
        let valid = match token {
            0 => len == 6,
            1 => matches!(payload, [0..=3 | 0x80 | 0x81 | 0x83]),
            2 => payload.ends_with(&[0]),
            3 => len == 4,
            4 | 6 => matches!(payload, [0 | 1]),
            5 => len == 36,
            7 => len == 32,
            8 => len > 0,
            _ => false,
        };
        if !valid {
            return None;
        }
    }
    let mut offset = body.len() - table.len();
    ranges.sort_unstable();
    for (start, end) in ranges.into_iter().flatten() {
        if start < offset {
            return None;
        }
        offset = end;
    }
    Some(())
}

/// Cassandra 原生协议 v3 至 v5，首个 OPTIONS 或 STARTUP 不能使用尚未协商的压缩。
pub(super) fn cassandra(data: &[u8]) -> Decision {
    if data
        .first()
        .is_some_and(|&version| !(3..=5).contains(&version))
    {
        return Decision::Reject;
    }
    let Some(header) = data.first_chunk::<9>() else {
        return Decision::NeedMore;
    };
    if !(header[1] == 0 || (header[0] == 5 && header[1] == 0x10)) || header[2] >= 128 {
        return Decision::Reject;
    }
    let Some(length) = be32(&header[5..]) else {
        return Decision::Reject;
    };
    match header[4] {
        5 => verdict(length == 0),
        1 if (2..=LIMIT - 9).contains(&length) => data
            .get(9..9 + length)
            .map_or(Decision::NeedMore, |body| verdict(startup(body).is_some())),
        _ => Decision::Reject,
    }
}

fn startup(mut data: &[u8]) -> Option<()> {
    let count = be16(data.split_off(..2)?)?;
    let mut cql = false;
    for _ in 0..count {
        let key = text(&mut data)?;
        let value = text(&mut data)?;
        if key == "CQL_VERSION" {
            let mut parts = value.split('.');
            if cql
                || parts.next()? != "3"
                || parts.next()?.parse::<u16>().is_err()
                || parts.next()?.parse::<u16>().is_err()
                || parts.next().is_some()
            {
                return None;
            }
            cql = true;
        }
    }
    (cql && data.is_empty()).then_some(())
}
