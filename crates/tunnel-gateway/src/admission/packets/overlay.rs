//! 校验远程接入的控制握手和二层网络的封装边界
//!
//! 创建时间：2026-12-30T13:08:31+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{integer, ip, word};

/// OpenVPN 只检查首次客户端硬重置的公开结构，认证交由目标服务完成
pub(super) fn openvpn(mut data: &[u8]) -> Option<()> {
    let opcode = *data.split_off_first()?;
    if !matches!(opcode, 0x08 | 0x38 | 0x50) || data.split_off(..8)? == [0; 8] {
        return None;
    }
    if opcode == 0x50 {
        // 第三代重置在控制消息后携带封装密钥，长度包含末尾两字节
        let (message, mut trailer) = data.split_at_checked(45)?;
        let length = trailer.len();
        if !(34..=1024).contains(&length) || !message.starts_with(&[0, 0, 0, 1]) {
            return None;
        }
        trailer.split_off(..length - 2)?;
        return (word(&mut trailer)? == length).then_some(());
    }
    match data.len() {
        // 首次请求没有待确认的消息，控制通道的初始消息号为零
        5 => (data == [0; 5]).then_some(()),
        45 if data.starts_with(&[0, 0, 0, 1]) => Some(()),
        // 常用认证摘要、八字节重放保护字段和五字节控制头
        29 | 33 | 41 | 45 | 61 | 77 => {
            let mut tail = &data[data.len() - 13..];
            (integer(&mut tail)? != 0 && tail.ends_with(&[0; 5])).then_some(())
        }
        _ => None,
    }
}

/// L2TPv2 控制连接从 SCCRQ 开始，此时对方尚未分配隧道和会话标识
pub(super) fn l2tp(mut data: &[u8]) -> Option<()> {
    let size = data.len();
    if word(&mut data)? != 0xc802 || word(&mut data)? != size || data.split_off(..8)? != [0; 8] {
        return None;
    }
    // 第一个属性必须是明文消息类型 SCCRQ
    if data.split_off(..8)? != [0x80, 8, 0, 0, 0, 0, 0, 1] {
        return None;
    }
    let mut fields = 0;
    while !data.is_empty() {
        let flags = word(&mut data)?;
        let vendor = word(&mut data)?;
        let kind = word(&mut data)?;
        let value = data.split_off(..(flags & 0x3ff).checked_sub(6)?)?;
        if flags & 0x3c00 != 0 {
            return None;
        }
        if vendor == 0 {
            match kind {
                2 if value == [1, 0] => fields |= 1,
                3 if value.len() == 4 => fields |= 2,
                7 if !value.is_empty() => fields |= 4,
                9 if value.len() == 2 && value != [0; 2] => fields |= 8,
                _ => {}
            }
        }
    }
    (fields == 15).then_some(())
}

/// 基础 VXLAN 头只置 VNI 有效位，保留位清零
pub(super) fn vxlan(mut data: &[u8]) -> Option<()> {
    let header = data.split_off(..8)?;
    if header[..4] != [8, 0, 0, 0] || header[7] != 0 {
        return None;
    }
    ethernet(data)
}

/// Geneve 选项长度按四字节计，逐项校验后再识别承载的协议
pub(super) fn geneve(mut data: &[u8]) -> Option<()> {
    let header = data.split_off(..8)?;
    if header[0] >> 6 != 0 || header[1] & 0x3f != 0 || header[7] != 0 {
        return None;
    }
    let mut options = data.split_off(..4 * usize::from(header[0] & 63))?;
    let mut critical = false;
    while !options.is_empty() {
        let option = options.split_off(..4)?;
        critical |= option[2] & 0x80 != 0;
        options.split_off(..4 * usize::from(option[3] & 31))?;
    }
    if critical && header[1] & 0x40 == 0 {
        return None;
    }
    match &header[2..4] {
        [0x65, 0x58] => ethernet(data),
        [8, 0] if data.first()? >> 4 == 4 => ip(data),
        [0x86, 0xdd] if data.first()? >> 4 == 6 => ip(data),
        _ => None,
    }
}

/// 至少保留一字节以太网负载，支持双层 VLAN 及以太网最小帧填充
fn ethernet(mut data: &[u8]) -> Option<()> {
    data.split_off(..12)?;
    let mut kind = word(&mut data)?;
    for _ in 0..2 {
        if matches!(kind, 0x8100 | 0x88a8) {
            word(&mut data)?;
            kind = word(&mut data)?;
        }
    }
    match kind {
        0x0800 if data.len() >= 20 && data[0] >> 4 == 4 => {
            let length = usize::from(u16::from_be_bytes([data[2], data[3]]));
            ip(data.get(..length)?)
        }
        0x86dd if data.len() >= 40 && data[0] >> 4 == 6 => {
            let size = 40 + usize::from(u16::from_be_bytes([data[4], data[5]]));
            ip(data.get(..size)?)
        }
        0x0806 => (data.len() >= 28 && data.starts_with(&[0, 1, 8, 0, 6, 4])).then_some(()),
        0x0600..=0xffff
            if !matches!(kind, 0x0800 | 0x86dd | 0x8100 | 0x88a8) && !data.is_empty() =>
        {
            Some(())
        }
        _ => None,
    }
}
