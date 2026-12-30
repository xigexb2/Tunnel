//! 对完整的 TLS ClientHello 检查协议声明，不终止 TLS 或读取业务明文。
//!
//! 创建时间：2026-12-30T13:00:31+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, MAX_PREFIX};
use rustls::server::Acceptor;

/// 每次查看的记录头数量上限，限制蓄意逐字节分割记录造成的重复工作。
const MAX_RECORDS: usize = 32;
/// RFC 8446 第 5.1 节规定的 TLS 明文记录载荷上限。
const MAX_FRAGMENT: usize = 1 << 14;

/// TLS 可接受未声明 ALPN 的握手，限定应用时须明确声明对应的协议。
pub(super) fn classify(name: &str, data: &[u8]) -> Decision {
    let records = match hello_records(data) {
        Ok(records) => records,
        Err(decision) => return decision,
    };
    if accepted(name, records) == Some(true) {
        Decision::Accept
    } else {
        Decision::Reject
    }
}

/// 仅遍历记录头和四字节握手头，完整到齐时才交给 rustls 解析一次。
fn hello_records(data: &[u8]) -> Result<&[u8], Decision> {
    let mut header = [0; 4];
    let mut received = 0;
    let mut offset = 0;
    for _ in 0..MAX_RECORDS {
        let record = &data[offset..];
        if record.first().is_some_and(|&kind| kind != 22)
            || record.get(1).is_some_and(|&major| major != 3)
            || record.get(2).is_some_and(|minor| !(1..=3).contains(minor))
        {
            return Err(Decision::Reject);
        }
        let [_, _, _, hi, lo, ..] = record else {
            return Err(Decision::NeedMore);
        };
        let length = usize::from(u16::from_be_bytes([*hi, *lo]));
        offset += 5 + length;
        if !(1..=MAX_FRAGMENT).contains(&length) || offset > MAX_PREFIX {
            return Err(Decision::Reject);
        }
        if offset > data.len() {
            return Err(Decision::NeedMore);
        }
        // ClientHello 的类型和三字节长度字段也可能跨多条记录。
        if received < header.len() {
            let count = length.min(header.len() - received);
            header[received..received + count].copy_from_slice(&record[5..5 + count]);
            if header[0] != 1 || header[1] != 0 {
                return Err(Decision::Reject);
            }
        }
        received += length;
        if received >= header.len() {
            let size = header.len() + usize::from(u16::from_be_bytes([header[2], header[3]]));
            // 首次握手需以 ClientHello 收尾，粘连的后续记录继续留在原缓冲区。
            if size + (offset - received) > MAX_PREFIX || received > size {
                return Err(Decision::Reject);
            }
            if received == size {
                return Ok(&data[..offset]);
            }
        }
    }
    Err(Decision::Reject)
}

/// 使用与网关公共 TLS 入口相同的握手解析器。ALPN 是客户端声明，不能用于认证。
fn accepted(name: &str, mut records: &[u8]) -> Option<bool> {
    let mut parser = Acceptor::default();
    while parser.read_tls(&mut records).ok()? != 0 {
        if let Some(accepted) = parser.accept().ok()? {
            let hello = accepted.client_hello();
            return Some(
                name == "tls"
                    || hello.alpn().is_some_and(|mut names| {
                        names.any(|alpn| match name {
                            "https" => matches!(alpn, b"h2" | b"http/1.1" | b"http/1.0"),
                            "mqtts" => alpn == b"mqtt",
                            "dot" => alpn == b"dot",
                            _ => false,
                        })
                    }),
            );
        }
    }
    None
}
