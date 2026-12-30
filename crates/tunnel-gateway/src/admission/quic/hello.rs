//! 重组乱序 CRYPTO 帧，按 TLS 1.3 和客户端声明的应用协议判定准入
//!
//! 创建时间：2026-12-30T12:06:31+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, varint};
use rustls::server::Acceptor;
use std::io::Read;

/// 将单个握手的缓存限制为一条 TLS 明文记录，另用位图记录已收到的字节
const MAX_HELLO: usize = 16 * 1024;

/// 仅在收到合法 Initial 中的非空 CRYPTO 帧后分配重组窗口
#[derive(Default)]
pub(super) struct ClientHello {
    bytes: Vec<u8>,
    present: Vec<u64>,
    received: usize,
}

impl ClientHello {
    /// 在服务端尚未应答时，仅允许填充、保活及携带握手的帧
    pub(super) fn receive(&mut self, mut frames: &[u8]) -> Option<()> {
        let mut crypto = false;
        while let Some(&kind) = frames.split_off_first() {
            match kind {
                0 | 1 => continue,
                6 => {
                    let offset = varint(&mut frames)?;
                    let length = varint(&mut frames)?;
                    self.insert(offset, frames.split_off(..length)?)?;
                    crypto = true;
                }
                _ => return None,
            }
        }
        crypto.then_some(())
    }

    /// 重传可以与已收到的片段重叠，但相同偏移的内容必须一致
    fn insert(&mut self, offset: usize, fragment: &[u8]) -> Option<()> {
        let end = offset.checked_add(fragment.len())?;
        if fragment.is_empty() || end > MAX_HELLO {
            return None;
        }
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.present.resize(end.div_ceil(64), 0);
        }
        for (position, &byte) in (offset..end).zip(fragment) {
            let word = &mut self.present[position / 64];
            let bit = 1_u64 << (position % 64);
            if *word & bit == 0 {
                *word |= bit;
                self.received += 1;
                self.bytes[position] = byte;
            } else if self.bytes[position] != byte {
                return None;
            }
        }
        Some(())
    }

    /// 收齐声明长度且没有空洞时才解析，避免重传触发重复的大块扫描
    pub(super) fn classify(&self, protocols: &[String]) -> Decision {
        if self.present.first().is_none_or(|word| word & 15 != 15) {
            return Decision::NeedMore;
        }
        let [1, 0, hi, lo, ..] = self.bytes.as_slice() else {
            return Decision::Reject;
        };
        let size = 4 + usize::from(u16::from_be_bytes([*hi, *lo]));
        if size > MAX_HELLO || self.bytes.len() > size {
            return Decision::Reject;
        }
        if self.received < size {
            return Decision::NeedMore;
        }
        match offered(&self.bytes, protocols) {
            Some(true) => Decision::Accept,
            _ => Decision::Reject,
        }
    }
}

/// 复用 rustls 的握手解析器，仅读取 ALPN，不生成响应也不终止业务 TLS
fn offered(hello: &[u8], protocols: &[String]) -> Option<bool> {
    // QUIC 的 CRYPTO 帧省略 TLS 记录头，给解析器补一条内存中的握手记录
    let [hi, lo] = u16::try_from(hello.len()).ok()?.to_be_bytes();
    let header = [22, 3, 3, hi, lo];
    let mut input = header.as_slice().chain(hello);
    let mut acceptor = Acceptor::default();
    while acceptor.read_tls(&mut input).ok()? != 0 {
        if let Some(accepted) = acceptor.accept().ok()? {
            check_quic_extensions(hello)?;
            let client = accepted.client_hello();
            // 通用 QUIC 可匹配任意应用，指定上层协议时严格匹配完整 ALPN。
            return Some(
                protocols.iter().any(|p| p == "quic")
                    || client.alpn().is_some_and(|mut names| {
                        names.any(|name| {
                            application(name).is_some_and(|id| protocols.iter().any(|p| p == id))
                        })
                    }),
            );
        }
    }
    None
}

/// 仅识别原生 QUIC 的应用标识。通过 HTTP/3 承载的子协议无法从首包区分。
fn application(name: &[u8]) -> Option<&'static str> {
    match name {
        b"h3" => Some("http3"),
        b"doq" => Some("doq"),
        b"smb" => Some("smb_quic"),
        b"mqtt" => Some("mqtt_quic"),
        b"libp2p" => Some("libp2p_quic"),
        b"moqt" | b"moq-00" | b"moq-01" | b"moq-02" => Some("moq"),
        [b'm', b'o', b'q', b't', b'-', b'0'..=b'9', b'0'..=b'9'] => Some("moq"),
        b"roq" => Some("rtp_quic"),
        _ => None,
    }
}

/// rustls 的通用接收器也接受普通 TLS，额外检查 QUIC 必须携带的扩展
fn check_quic_extensions(hello: &[u8]) -> Option<()> {
    // 略过握手头、旧版协议号、随机数、会话标识、密码套件和压缩方法
    let mut input = hello.get(38..)?;
    let session = usize::from(*input.split_off_first()?);
    input.split_off(..session)?;
    vector(&mut input)?;
    let compression = usize::from(*input.split_off_first()?);
    input.split_off(..compression)?;
    let mut extensions = vector(&mut input)?;
    let mut tls13 = false;
    let mut transport = false;
    while !extensions.is_empty() {
        let kind = extensions.split_off(..2)?;
        let value = vector(&mut extensions)?;
        match kind {
            [0, 43] => {
                let (&length, versions) = value.split_first()?;
                let (pairs, tail) = versions.as_chunks::<2>();
                tls13 = usize::from(length) == versions.len()
                    && tail.is_empty()
                    && pairs.contains(&[3, 4]);
            }
            [0, 57] => transport = !value.is_empty(),
            _ => {}
        }
    }
    (tls13 && transport && input.is_empty()).then_some(())
}

/// 读取带双字节网络序长度的 TLS 向量
fn vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u16::from_be_bytes(input.split_off(..2)?.try_into().ok()?);
    input.split_off(..usize::from(length))
}
