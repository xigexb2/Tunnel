//! 校验移动核心网的用户面、控制面及转发控制协议
//!
//! 创建时间：2026-12-30T13:09:26+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{block, integer, word};

/// GTPv1-U 用户数据和路径维护，扩展头长度包含首尾两个控制字段
pub(super) fn gtpu(mut data: &[u8]) -> Option<()> {
    let flags = *data.split_off_first()?;
    let kind = *data.split_off_first()?;
    // GTPv1 的长度不含八字节固定头，隧道标识属于该固定头。
    let size = word(&mut data)?;
    let tunnel = integer(&mut data)?;
    if flags & 0xf8 != 0x30 || size != data.len() {
        return None;
    }
    if flags & 7 != 0 {
        let mut extension = data.split_off(..4)?[3];
        if flags & 4 != 0 {
            while extension != 0 {
                let length = 4 * usize::from(*data.split_off_first()?);
                let value = data.split_off(..length.checked_sub(1)?)?;
                extension = *value.last()?;
            }
        }
    }
    match kind {
        1 if tunnel == 0 && flags & 2 != 0 && data.is_empty() => Some(()),
        2 if tunnel == 0 && flags & 2 != 0 && matches!(data, [14, _]) => Some(()),
        254 if tunnel != 0 && data.is_empty() => Some(()),
        255 if tunnel != 0 => super::ip(data),
        _ => None,
    }
}

/// GTPv2-C 可在主消息后附带一条消息，逐个核对其独立长度和信息元素
pub(super) fn gtpc(mut data: &[u8]) -> Option<()> {
    for _ in 0..2 {
        let flags = *data.split_off_first()?;
        let kind = *data.split_off_first()?;
        let mut message = block(&mut data)?;
        if flags & 0xe3 != 0x40
            || !matches!(kind, 1..=3 | 32..=41 | 64..=73 | 95..=104 | 128..=141 | 149..=171 | 176..=181 | 200..=201 | 211..=217 | 231..=236)
        {
            return None;
        }
        if flags & 8 != 0 {
            if kind <= 3 {
                return None;
            }
            integer(&mut message)?;
        } else if kind > 3 {
            return None;
        }
        let sequence = message.split_off(..4)?;
        if flags & 4 == 0 && sequence[3] != 0 {
            return None;
        }
        let mut recovery = false;
        let mut count = 0;
        while let Some(&tag) = message.split_off_first() {
            let size = word(&mut message)?;
            let instance = *message.split_off_first()?;
            if tag == 0 || instance & 0xf0 != 0 {
                return None;
            }
            message.split_off(..size)?;
            recovery |= tag == 3 && size == 1;
            count += 1;
        }
        if kind <= 2 && !recovery || kind > 3 && count == 0 {
            return None;
        }
        if flags & 0x10 == 0 {
            return data.is_empty().then_some(());
        }
    }
    None
}

/// PFCPv1 区分节点和会话消息，心跳必须携带恢复时间戳
pub(super) fn pfcp(mut data: &[u8]) -> Option<()> {
    let flags = *data.split_off_first()?;
    let kind = *data.split_off_first()?;
    if flags & 0xfc != 0x20 || word(&mut data)? != data.len() {
        return None;
    }
    match kind {
        1..=15 if flags & 3 == 0 => {}
        50..=57 if flags & 1 != 0 => {
            data.split_off(..8)?;
        }
        _ => return None,
    }
    let sequence = data.split_off(..4)?;
    if flags & 2 == 0 && sequence[3] != 0 {
        return None;
    }
    let mut recovery = false;
    let mut count = 0;
    while !data.is_empty() {
        let tag = word(&mut data)?;
        let value = block(&mut data)?;
        if tag == 0 || (tag & 0x8000 != 0 && value.len() < 2) {
            return None;
        }
        recovery |= tag == 96 && value.len() == 4;
        count += 1;
    }
    ((kind <= 2 && recovery) || kind == 11 || (kind > 2 && count > 0)).then_some(())
}
