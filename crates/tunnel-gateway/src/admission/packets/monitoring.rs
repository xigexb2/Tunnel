//! 校验流量采样、路由通告、故障检测和时钟同步报文
//!
//! 创建时间：2026-12-30T13:10:19+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{block, integer, word};

/// sFlow v5 的每个采样及其记录都有独立的 XDR 长度和四字节对齐
pub(super) fn sflow(mut data: &[u8]) -> Option<()> {
    if integer(&mut data)? != 5 {
        return None;
    }
    let address_size = match integer(&mut data)? {
        1 => 4,
        2 => 16,
        _ => return None,
    };
    data.split_off(..address_size + 12)?;
    let count = integer(&mut data)?;
    if count == 0 || count as usize > data.len() / 8 {
        return None;
    }
    for _ in 0..count {
        let kind = integer(&mut data)?;
        let mut sample = opaque(&mut data)?;
        let header = match kind {
            1 => 28,
            2 => 8,
            3 => 40,
            4 => 12,
            5 => 28,
            _ => return None,
        };
        sample.split_off(..header)?;
        let records = integer(&mut sample)?;
        if records as usize > sample.len() / 8 {
            return None;
        }
        for _ in 0..records {
            if integer(&mut sample)? == 0 || opaque(&mut sample)?.is_empty() {
                return None;
            }
        }
        if !sample.is_empty() {
            return None;
        }
    }
    data.is_empty().then_some(())
}

/// XDR 不透明字段的声明长度不包括尾部填充
fn opaque<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::try_from(integer(data)?).ok()?;
    let value = data.split_off(..length)?;
    if data
        .split_off(..(4 - length % 4) % 4)?
        .iter()
        .any(|&b| b != 0)
    {
        return None;
    }
    Some(value)
}

/// RIP v1/v2 使用固定长度路由项，整表请求必须带不可达度量
pub(super) fn rip(mut data: &[u8]) -> Option<()> {
    let header = data.split_off(..4)?;
    if !matches!(header, [1 | 2, 1 | 2, 0, 0])
        || data.len() > 500
        || data.is_empty()
        || !data.len().is_multiple_of(20)
    {
        return None;
    }
    if header[1] == 2 && data.starts_with(&[255, 255, 0, 2]) {
        data.split_off(..20)?;
    }
    if header[0] == 1 && data.len() == 20 && data[..19] == [0; 19] && data[19] == 16 {
        return Some(());
    }
    if data.is_empty() {
        return None;
    }
    for entry in data.as_chunks::<20>().0 {
        if !entry.starts_with(&[0, 2])
            || (header[1] == 1 && (entry[2..4] != [0; 2] || entry[8..16] != [0; 8]))
        {
            return None;
        }
        let metric = u32::from_be_bytes(entry[16..].try_into().ok()?);
        if !(1..=16).contains(&metric) {
            return None;
        }
    }
    Some(())
}

/// BFD v1 控制消息要求本地标识非零，已建立状态还需对端标识
pub(super) fn bfd(mut data: &[u8]) -> Option<()> {
    let size = data.len();
    let header = data.split_off(..24)?;
    if header[0] >> 5 != 1
        || header[1] & 1 != 0
        || header[1] & 0x30 == 0x30
        || header[2] == 0
        || usize::from(header[3]) != size
        || header[4..8] == [0; 4]
        || (header[1] >> 6 >= 2 && header[8..12] == [0; 4])
    {
        return None;
    }
    if header[1] & 4 == 0 {
        return data.is_empty().then_some(());
    }
    if usize::from(*data.get(1)?) != data.len() {
        return None;
    }
    matches!(
        (data[0], data.len()),
        (1, 4..=19) | (2 | 3, 24) | (4 | 5, 28)
    )
    .then_some(())
}

/// HSRP v1 使用固定头，v2 的首个组状态 TLV 包含 IP 版本和组号
pub(super) fn hsrp(mut data: &[u8]) -> Option<()> {
    if data.len() == 20
        && data[3] > 0
        && data[4] > data[3]
        && matches!(
            data,
            [0, 0..=2, 0 | 1 | 2 | 4 | 8 | 16 | 32, _, _, _, _, 0, ..]
        )
    {
        return Some(());
    }
    let group = data.split_off(..42)?;
    if !matches!(group, [1, 40, 2, 0..=2, 0..=6, 4 | 6, 0..=15, ..]) {
        return None;
    }
    while let Some(&tag) = data.split_off_first() {
        let length = usize::from(*data.split_off_first()?);
        if tag == 0 || length == 0 {
            return None;
        }
        data.split_off(..length)?;
    }
    Some(())
}

/// PTP v2 各消息具有固定主体和可选的偶数字节 TLV
pub(super) fn ptp(mut data: &[u8]) -> Option<()> {
    let size = data.len();
    let header = data.split_off(..34)?;
    if header[1] & 15 != 2
        || usize::from(u16::from_be_bytes([header[2], header[3]])) != size
        || header[20..30] == [0; 10]
    {
        return None;
    }
    let body = match header[0] & 15 {
        0 | 1 | 8 => 10,
        2 | 3 | 9 | 10 => 20,
        11 => 30,
        12 => 10,
        13 => 14,
        _ => return None,
    };
    data.split_off(..body)?;
    if matches!(header[0] & 15, 12 | 13) && data.is_empty() {
        return None;
    }
    while !data.is_empty() {
        word(&mut data)?;
        if !block(&mut data)?.len().is_multiple_of(2) {
            return None;
        }
    }
    Some(())
}
