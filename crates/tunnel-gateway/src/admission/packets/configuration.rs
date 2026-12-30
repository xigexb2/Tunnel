//! 检查地址配置、名称查询和端口映射请求的字段边界
//!
//! 创建时间：2026-12-30T13:09:42+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{block, word};

/// DHCPv6 仅检查业务载荷，普通请求和中继请求使用各自的头部
pub(super) fn dhcpv6(mut data: &[u8]) -> Option<()> {
    let kind = *data.split_off_first()?;
    match kind {
        1 | 3..=6 | 8 | 9 | 11 => {
            data.split_off(..3)?;
        }
        12 if *data.split_off_first()? < 32 => {
            data.split_off(..32)?;
        }
        _ => return None,
    }
    let mut client = false;
    let mut relay = false;
    let mut options = 0;
    while !data.is_empty() {
        let code = word(&mut data)?;
        let value = block(&mut data)?;
        match code {
            0 => return None,
            1 if value.len() >= 4 && !client => client = true,
            9 if kind == 12 && value.len() >= 4 && !relay => relay = true,
            1 | 9 => return None,
            3 | 25 if value.len() < 12 => return None,
            6 if !value.len().is_multiple_of(2) => return None,
            8 if value.len() != 2 => return None,
            _ => {}
        }
        options += 1;
    }
    match kind {
        12 if relay => Some(()),
        11 if options > 0 => Some(()),
        1..=9 if client => Some(()),
        _ => None,
    }
}

/// NBNS 名称和节点状态查询，首标签为 16 字节名称的双字符编码
pub(super) fn nbns(mut data: &[u8]) -> Option<()> {
    word(&mut data)?;
    let flags = word(&mut data)?;
    if flags & !0x0110 != 0 || data.split_off(..8)? != [0, 1, 0, 0, 0, 0, 0, 0] {
        return None;
    }
    if *data.split_off_first()? != 32
        || !data
            .split_off(..32)?
            .iter()
            .all(|b| (b'A'..=b'P').contains(b))
    {
        return None;
    }
    // 可选的作用域使用 DNS 标签编码，首个名称不能向前引用其他名称
    let mut size = 33;
    loop {
        let length = usize::from(*data.split_off_first()?);
        size += 1 + length;
        if length > 63 || size > 255 {
            return None;
        }
        if length == 0 {
            break;
        }
        data.split_off(..length)?;
    }
    matches!(data, [0, 0x20 | 0x21, 0, 1]).then_some(())
}

/// NAT-PMP 外部地址查询只有两个零字节，端口映射请求还需检查保留字段
pub(super) fn nat_pmp(data: &[u8]) -> Option<()> {
    match data {
        [0, 0] => Some(()),
        [0, 1 | 2, 0, 0, ..] if data.len() == 12 => {
            (data[4..6] != [0; 2] || data[6..] == [0; 6]).then_some(())
        }
        _ => None,
    }
}

/// PCP v2 的 ANNOUNCE、MAP 和 PEER 请求，选项按四字节对齐
pub(super) fn pcp(mut data: &[u8]) -> Option<()> {
    if data.len() > 1100 || !data.len().is_multiple_of(4) {
        return None;
    }
    let header = data.split_off(..24)?;
    if header[0] != 2 || header[2..4] != [0; 2] || header[8..24] == [0; 16] {
        return None;
    }
    match header[1] {
        0 if header[4..8] == [0; 4] => {}
        1 | 2 => {
            let map = data.split_off(..36)?;
            if map[13..16] != [0; 3] || (map[12] == 0 && map[16..18] != [0; 2]) {
                return None;
            }
            if header[1] == 2 && data.split_off(..20)?[2..4] != [0; 2] {
                return None;
            }
        }
        _ => return None,
    }
    while !data.is_empty() {
        if *data.split_off_first()? == 0 || *data.split_off_first()? != 0 {
            return None;
        }
        let size = block(&mut data)?.len();
        let padding = (4 - size % 4) % 4;
        if data.split_off(..padding)?.iter().any(|&b| b != 0) {
            return None;
        }
    }
    Some(())
}
