//! 按首个协商消息或请求帧识别数据库、远程调用和消息中间件。
//!
//! 创建时间：2026-12-30T13:08:33+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, MAX_PREFIX};

mod database;
mod messaging;
mod rpc;

type Parse<T = ()> = Result<T, Decision>;

/// 仅校验已配置的协议，不保留握手内容，不消费后续粘连数据。
pub(super) fn classify(name: &str, data: &[u8], previous: usize) -> Decision {
    if previous > data.len() || data.len() > MAX_PREFIX {
        return Decision::Reject;
    }
    let result = match name {
        "clickhouse" => database::clickhouse(data),
        "oracle_tns" => database::oracle(data),
        "bolt" => database::bolt(data),
        "drda" => database::drda(data),
        "dubbo" => rpc::dubbo(data),
        "thrift" => rpc::thrift(data),
        "hazelcast" => rpc::hazelcast(data),
        "pulsar" => messaging::pulsar(data),
        "rocketmq" => messaging::rocketmq(data),
        "nsq" => messaging::nsq(data),
        "java_rmi" => {
            // JRMP 流协议在选择传输模式后即等待服务端应答。
            let mut input = data;
            magic(&mut input, b"JRMI\0\x02")
                .and_then(|()| check(matches!(byte(&mut input)?, 0x4b..=0x4d)))
        }
        "jdwp" => magic(&mut &data[..], b"JDWP-Handshake"),
        _ => Err(Decision::Reject),
    };
    match result {
        Ok(()) => Decision::Accept,
        Err(Decision::NeedMore) if data.len() >= MAX_PREFIX => Decision::Reject,
        Err(reason) => reason,
    }
}

fn check(valid: bool) -> Parse {
    if valid { Ok(()) } else { Err(Decision::Reject) }
}

fn magic(data: &mut &[u8], expected: &[u8]) -> Parse {
    check(expected.starts_with(data) || data.starts_with(expected))?;
    take(data, expected.len())?;
    Ok(())
}

fn take<'a>(data: &mut &'a [u8], count: usize) -> Parse<&'a [u8]> {
    check(count <= MAX_PREFIX)?;
    data.split_off(..count).ok_or(Decision::NeedMore)
}

fn byte(data: &mut &[u8]) -> Parse<u8> {
    data.split_off_first().copied().ok_or(Decision::NeedMore)
}

fn be16(data: &mut &[u8]) -> Parse<usize> {
    let bytes = take(data, 2)?;
    Ok(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
}

fn be32(data: &mut &[u8]) -> Parse<usize> {
    let bytes = take(data, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize)
}

/// 逐字节读取无符号变长整数，禁止末组越界。
fn varint(data: &mut &[u8]) -> Parse<u64> {
    let mut value = 0;
    for shift in (0..=63).step_by(7) {
        let part = byte(data)?;
        check(shift < 63 || part <= 1)?;
        value |= u64::from(part & 127) << shift;
        if part < 128 {
            return Ok(value);
        }
    }
    Err(Decision::Reject)
}

fn compact<'a>(data: &mut &'a [u8]) -> Parse<&'a [u8]> {
    let length = varint(data)?;
    check(length <= MAX_PREFIX as u64)?;
    take(data, length as usize)
}

/// 整帧收齐后，内部字段不完整属于格式错误，不能再借用下一帧补足。
fn complete(result: Parse) -> Parse {
    result.map_err(|_| Decision::Reject)
}

fn label(value: &[u8]) -> bool {
    !value.is_empty() && std::str::from_utf8(value).is_ok_and(|v| !v.chars().any(char::is_control))
}
