//! 识别 AMQP 协商、Kafka 初始请求、ZooKeeper 会话和 STOMP 连接帧。
//!
//! 创建时间：2026-12-30T13:02:22+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, be16, be32, text, verdict};

/// AMQP 0-9-1 与 1.0 的协商头均为八字节，后者包含 TLS、SASL 协商。
pub(super) fn amqp(data: &[u8]) -> Decision {
    let headers = [
        b"AMQP\0\0\x09\x01",
        b"AMQP\0\x01\0\0",
        b"AMQP\x02\x01\0\0",
        b"AMQP\x03\x01\0\0",
    ];
    if headers.iter().any(|header| data.starts_with(&header[..])) {
        Decision::Accept
    } else if headers.iter().any(|header| header.starts_with(data)) {
        Decision::NeedMore
    } else {
        Decision::Reject
    }
}

pub(super) fn kafka(body: &[u8]) -> bool {
    kafka_request(body).is_some()
}

/// 请求头包含 API、版本、关联编号和可空客户端名。新版本 ApiVersions 还有两组标签。
fn kafka_request(body: &[u8]) -> Option<()> {
    let key = be16(body)?;
    let version = be16(body.get(2..)?)?;
    let mut data = body.get(8..)?;
    let length = be16(data.split_off(..2)?)?;
    match length {
        0xffff => {}
        0..=0x7fff => {
            std::str::from_utf8(data.split_off(..length)?).ok()?;
        }
        _ => return None,
    }
    match (key, version) {
        (18, 0..=2) => {}
        (18, 3..=4) => {
            tags(&mut data)?;
            for _ in 0..2 {
                let length = varint(&mut data)?.checked_sub(1)?;
                let value = std::str::from_utf8(data.split_off(..length)?).ok()?;
                if value.is_empty() || value.contains('\0') {
                    return None;
                }
            }
            tags(&mut data)?;
        }
        (17, 0..=1) => {
            let mechanism = text(&mut data)?;
            if !mechanism
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return None;
            }
        }
        _ => return None,
    }
    data.is_empty().then_some(())
}

/// 无符号变长整数最多五字节，末字节只能占用剩下四位。
fn varint(data: &mut &[u8]) -> Option<usize> {
    let mut value = 0;
    for shift in (0..=28).step_by(7) {
        let byte = *data.split_off_first()?;
        if shift == 28 && byte > 15 {
            return None;
        }
        value |= usize::from(byte & 127) << shift;
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

fn tags(data: &mut &[u8]) -> Option<()> {
    let mut previous = None;
    for _ in 0..varint(data)? {
        let tag = varint(data)?;
        if previous.is_some_and(|prior| tag <= prior) {
            return None;
        }
        previous = Some(tag);
        let length = varint(data)?;
        data.split_off(..length)?;
    }
    Some(())
}

/// 会话口令由服务端生成，初次握手允许空口令，较新客户端可携带只读标志。
pub(super) fn zookeeper(body: &[u8]) -> bool {
    let Some(header) = body.first_chunk::<28>() else {
        return false;
    };
    if header[..4] != [0; 4] || !matches!(be32(&header[12..]), Some(1..=0x7fffffff)) {
        return false;
    }
    let size = match be32(&header[24..]) {
        Some(16) => 16,
        Some(0 | 0xffffffff) if header[16..24] == [0; 8] => 0,
        _ => return false,
    };
    matches!(body.get(28 + size..), Some([] | [0 | 1]))
}

/// STOMP 握手帧没有正文。只扫描新增部分寻找终止符，收到整帧后一次性校验头部。
pub(super) fn stomp(data: &[u8], previous: usize) -> Decision {
    let starts = [
        b"CONNECT\n".as_slice(),
        b"CONNECT\r\n",
        b"STOMP\n",
        b"STOMP\r\n",
    ];
    if !starts
        .iter()
        .any(|s| s.starts_with(data) || data.starts_with(s))
    {
        return Decision::Reject;
    }
    let Some(end) = data[previous..].iter().position(|&b| b == 0) else {
        return Decision::NeedMore;
    };
    verdict(connect_headers(&data[..previous + end]).is_some())
}

fn connect_headers(frame: &[u8]) -> Option<()> {
    let mut lines = std::str::from_utf8(frame)
        .ok()?
        .strip_suffix('\n')?
        .split('\n');
    let command = lines.next()?.trim_end_matches('\r');
    let mut host = false;
    let mut version = false;
    let mut legacy = false;
    while let Some(line) = lines.next() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            return (lines.next().is_none()
                && ((host && version) || (command == "CONNECT" && (!version || legacy))))
                .then_some(());
        }
        let (key, value) = line.split_once(':')?;
        if key.is_empty() || line.contains('\r') {
            return None;
        }
        match key {
            "host" => host = !value.is_empty(),
            "accept-version" => {
                version = value.split(',').any(|v| matches!(v, "1.0" | "1.1" | "1.2"));
                if !version {
                    return None;
                }
                legacy = value.split(',').any(|v| v == "1.0");
            }
            "content-length" if value != "0" => return None,
            _ => {}
        }
    }
    None
}
