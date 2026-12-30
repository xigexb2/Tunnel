//! 按连接隔离 QUIC Initial，识别重组后的客户端握手
//!
//! 创建时间：2026-12-30T12:05:43+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::Decision;
use hello::ClientHello;
use rustls::{
    Side,
    quic::{DirectionalKeys, Version},
};

mod hello;

/// 同一来源的待识别连接只保留一组连接标识及有界握手窗口
#[derive(Default)]
pub(crate) struct Inspector {
    connection: Option<Initial>,
    hello: ClientHello,
}

/// 使用 RFC 9001 公开的 Initial 套件校验包格式，不建立业务 TLS 会话
struct Initial {
    identity: Vec<u8>,
    keys: DirectionalKeys,
}

impl Inspector {
    /// 每次传入一个原始数据报，只有等待完整握手时才需要调用方保留状态
    pub(crate) fn inspect(&mut self, protocols: &[String], packet: &[u8]) -> Decision {
        if packet.len() < 1200 || self.datagram(packet).is_none() {
            return Decision::Reject;
        }
        self.hello.classify(protocols)
    }

    /// 顺次拆分长首部包，限制单个数据报内包数，防止大量短包耗尽处理预算
    fn datagram(&mut self, mut data: &[u8]) -> Option<()> {
        for index in 0..8 {
            let start = data;
            let kind = data.split_off_first()? & 0xf0;
            let (version, initial) = match data.split_off(..4)? {
                [0, 0, 0, 1] => (Version::V1, 0xc0),
                [0x6b, 0x33, 0x43, 0xcf] => (Version::V2, 0xd0),
                _ => return None,
            };
            let destination = connection_id(&mut data)?;
            connection_id(&mut data)?;
            // 将版本和两个带长度的连接 ID 一起绑定，避免跨连接拼接握手
            let identity = start.get(1..start.len() - data.len())?;
            let early_data = index != 0 && kind == initial + 0x10;
            if kind == initial {
                let token = varint(&mut data)?;
                data.split_off(..token)?;
            } else if !early_data {
                return None;
            }
            let length = varint(&mut data)?;
            let offset = start.len() - data.len();
            if length < 20 || destination.len() < 8 {
                return None;
            }
            data.split_off(..length)?;
            let connection = self.connection.get_or_insert_with(|| Initial {
                identity: identity.to_vec(),
                keys: tunnel_pki::quic_initial_suite()
                    .keys(destination, Side::Server, version)
                    .remote,
            });
            if connection.identity != identity {
                return None;
            }
            // 与 Initial 合并的 0-RTT 仅核对包边界和连接标识，不参与识别
            if !early_data {
                let mut packet = start[..start.len() - data.len()].to_vec();
                let frames = connection.frames(&mut packet, offset)?;
                self.hello.receive(frames)?;
            }
            // 部分实现把凑足路径最小长度的零填充放在最后一个包之外。
            if data.iter().all(|&byte| byte == 0) {
                return Some(());
            }
        }
        None
    }
}

impl Initial {
    /// 在副本中校验 Initial 并提取帧，保留入站原始数据供放行后转发
    fn frames<'a>(&self, packet: &'a mut [u8], offset: usize) -> Option<&'a [u8]> {
        let (prefix, body) = packet.split_at_mut_checked(offset)?;
        let (number, sample) = body.split_at_mut_checked(4)?;
        let first = prefix.first_mut()?;
        self.keys
            .header
            .decrypt_in_place(sample.get(..self.keys.header.sample_len())?, first, number)
            .ok()?;
        if *first & 0x0c != 0 {
            return None;
        }
        // 尚未向后端转发，按 RFC 9000 §17.1 客户端未收到确认，包号完整编码
        let size = usize::from(*first & 3) + 1;
        let packet_number = number[..size]
            .iter()
            .fold(0_u64, |value, &byte| (value << 8) | u64::from(byte));
        let (header, payload) = packet.split_at_mut(offset + size);
        self.keys
            .packet
            .decrypt_in_place(packet_number, header, payload)
            .ok()
    }
}

/// 读取 QUIC v1/v2 的长首部连接标识，长度上限为 20 字节
fn connection_id<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(*input.split_off_first()?);
    if len > 20 {
        return None;
    }
    input.split_off(..len)
}

/// 读取 RFC 9000 变长整数，超出本机地址范围的长度或偏移直接拒绝
fn varint(input: &mut &[u8]) -> Option<usize> {
    let first = *input.split_off_first()?;
    let rest = (1usize << (first >> 6)) - 1;
    let mut value = u64::from(first & 0x3f);
    for &byte in input.split_off(..rest)? {
        value = (value << 8) | u64::from(byte);
    }
    usize::try_from(value).ok()
}
