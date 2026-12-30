//! 识别 BitTorrent 控制报文、Source 查询和基岩版离线握手。
//!
//! 创建时间：2026-12-30T13:10:28+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::word;

/// BEP 29 的初始 SYN 不承载应用数据，扩展字段逐项检查长度和关联类型。
pub(super) fn utp(data: &[u8]) -> bool {
    if data.len() < 20
        || data[0] != 0x41
        || data[8..12] != [0; 4]
        || data[12..16] == [0; 4]
        || word(&data[18..]) != 0
    {
        return false;
    }
    let mut kind = data[1];
    let mut extensions = &data[20..];
    while kind != 0 {
        let [next, size, rest @ ..] = extensions else {
            return false;
        };
        if kind != 2 || *size != 8 || rest.len() < 8 {
            return false;
        }
        kind = *next;
        extensions = &rest[8..];
    }
    extensions.is_empty()
}

/// Source 查询的 INFO 可附四字节挑战值，PLAYER、RULES 请求则必须附带。
pub(super) fn source(data: &[u8]) -> bool {
    let Some((kind, body)) = data.strip_prefix(&[0xff; 4]).and_then(|d| d.split_first()) else {
        return false;
    };
    match kind {
        0x54 => body
            .strip_prefix(b"Source Engine Query\0")
            .is_some_and(|tail| matches!(tail.len(), 0 | 4)),
        0x55 | 0x56 => body.len() == 4,
        _ => false,
    }
}

/// 基岩版 RakNet 未连接探测或首次 MTU 协商，检查离线标记和零填充。
pub(super) fn bedrock(data: &[u8]) -> bool {
    let magic = b"\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78";
    match data.first() {
        Some(1 | 2) => data.len() == 33 && &data[9..25] == magic,
        Some(5) => {
            (18..=1472).contains(&data.len())
                && &data[1..17] == magic
                && matches!(data[17], 10 | 11)
                && data[18..].iter().all(|&b| b == 0)
        }
        _ => false,
    }
}

/// BEP 5 查询必须含事务编号、方法名、参数字典和查询标记。
pub(super) fn dht(mut data: &[u8]) -> Option<()> {
    data = data.strip_prefix(b"d")?;
    let mut args = None;
    let mut method = None;
    let mut transaction = false;
    let mut query = false;
    while data.first()? != &b'e' {
        match bytes(&mut data)? {
            b"a" if args.is_none() => args = Some(arguments(&mut data)?),
            b"q" if method.is_none() => method = Some(bytes(&mut data)?),
            b"t" if !transaction => {
                transaction = (1..=32).contains(&bytes(&mut data)?.len());
                if !transaction {
                    return None;
                }
            }
            b"y" if !query && bytes(&mut data)? == b"q" => query = true,
            b"a" | b"q" | b"t" | b"y" => return None,
            _ => skip(&mut data, 0)?,
        }
    }
    if !query || !transaction || data != b"e" {
        return None;
    }
    let args = args?;
    match method? {
        b"ping" => Some(()),
        b"find_node" | b"get" | b"sample_infohashes" if args.target => Some(()),
        b"get_peers" if args.hash => Some(()),
        b"announce_peer" if args.hash && args.token && args.port => Some(()),
        _ => None,
    }
}

/// DHT 节点标识、目标和资源摘要均为二十字节。
#[derive(Default)]
struct Arguments {
    target: bool,
    hash: bool,
    token: bool,
    port: bool,
}

fn arguments(data: &mut &[u8]) -> Option<Arguments> {
    *data = data.strip_prefix(b"d")?;
    let mut args = Arguments::default();
    let mut id = false;
    while data.first()? != &b'e' {
        match bytes(data)? {
            b"id" if !id && bytes(data)?.len() == 20 => id = true,
            b"target" if !args.target && bytes(data)?.len() == 20 => args.target = true,
            b"info_hash" if !args.hash && bytes(data)?.len() == 20 => args.hash = true,
            b"token" if !args.token && !bytes(data)?.is_empty() => args.token = true,
            b"port" if !args.port && (1..=65535).contains(&integer(data)?) => args.port = true,
            b"id" | b"target" | b"info_hash" | b"token" | b"port" => return None,
            _ => skip(data, 0)?,
        }
    }
    data.split_off_first()?;
    id.then_some(args)
}

/// 附加字段允许合法的 Bencode 值，限制嵌套深度并逐个消费字典键值对。
fn skip(data: &mut &[u8], depth: u8) -> Option<()> {
    if depth > 8 {
        return None;
    }
    match data.first()? {
        b'd' | b'l' => {
            let dict = *data.split_off_first()? == b'd';
            while data.first()? != &b'e' {
                if dict {
                    bytes(data)?;
                }
                skip(data, depth + 1)?;
            }
            data.split_off_first()?;
        }
        b'i' => {
            integer(data)?;
        }
        _ => {
            bytes(data)?;
        }
    }
    Some(())
}

/// 长度字段只允许无前导零的无符号十进制数。
fn bytes<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let end = data.iter().take(6).position(|&b| b == b':')?;
    let size = data.split_off(..end)?;
    if (end > 1 && size[0] == b'0') || !size.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let size = std::str::from_utf8(size).ok()?.parse::<usize>().ok()?;
    data.split_off_first()?;
    data.split_off(..size)
}

/// 拒绝负零、前导零和溢出值。
fn integer(data: &mut &[u8]) -> Option<i64> {
    *data = data.strip_prefix(b"i")?;
    let end = data.iter().take(21).position(|&b| b == b'e')?;
    let value = data.split_off(..end)?;
    if value.starts_with(b"-0") || value.starts_with(b"+") || (end > 1 && value[0] == b'0') {
        return None;
    }
    data.split_off_first()?;
    std::str::from_utf8(value).ok()?.parse().ok()
}
