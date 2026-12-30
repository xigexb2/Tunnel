//! 识别常见 UDP 服务、设备发现和楼宇控制的首个报文
//!
//! 创建时间：2026-12-30T13:00:31+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{short, word};

/// NTP 客户端和主动对等请求，排除管理命令并检查扩展字段边界
pub(super) fn ntp(mut input: &[u8]) -> Option<()> {
    let header = input.split_off(..48)?;
    if !matches!((header[0] >> 3) & 7, 1..=4) || !matches!(header[0] & 7, 1 | 3) || header[1] > 16 {
        return None;
    }
    while !matches!(input.len(), 0 | 4 | 20 | 24 | 36) {
        word(&mut input)?;
        let length = word(&mut input)?;
        if length < 16 || !length.is_multiple_of(4) {
            return None;
        }
        input.split_off(..length - 4)?;
    }
    Some(())
}

/// DHCPv4 请求保留 BOOTP 固定头，必须带魔数、唯一消息类型及结束选项
pub(super) fn dhcp(mut input: &[u8]) -> Option<()> {
    let header = input.split_off(..240)?;
    if header[0] != 1 || header[2] > 16 || header[236..] != [99, 130, 83, 99] {
        return None;
    }
    let mut message = false;
    while let Some(&code) = input.split_off_first() {
        match code {
            0 => continue,
            255 => return (message && input.iter().all(|&b| b == 0)).then_some(()),
            53 => {
                if message || !matches!(short(&mut input)?, [1 | 3 | 4 | 7 | 8 | 10 | 14 | 16]) {
                    return None;
                }
                message = true;
            }
            _ => {
                short(&mut input)?;
            }
        }
    }
    None
}

/// TFTP 仅读取和写入请求可启动传输，可选协商项必须成对出现
pub(super) fn tftp(mut input: &[u8]) -> Option<()> {
    if input.len() > 512 || !matches!(word(&mut input)?, 1 | 2) {
        return None;
    }
    let mut fields = input.strip_suffix(&[0])?.split(|&byte| byte == 0);
    let file = fields.next()?;
    let mode = fields.next()?;
    if file.is_empty()
        || !(mode.eq_ignore_ascii_case(b"octet")
            || mode.eq_ignore_ascii_case(b"netascii")
            || mode.eq_ignore_ascii_case(b"mail"))
    {
        return None;
    }
    while let Some(key) = fields.next() {
        let value = fields.next()?;
        if key.is_empty() || value.is_empty() || !key.iter().chain(value).all(u8::is_ascii_graphic)
        {
            return None;
        }
    }
    Some(())
}

/// CoAP 仅接受确认或非确认请求，跳过合法选项后检查负载标记
pub(super) fn coap(mut input: &[u8]) -> Option<()> {
    let header = input.split_off(..4)?;
    let token = usize::from(header[0] & 15);
    if !matches!(header[0] >> 4, 4 | 5) || token > 8 || !matches!(header[1], 1..=7) {
        return None;
    }
    input.split_off(..token)?;
    let mut number = 0;
    while let Some(&field) = input.split_off_first() {
        if field == 255 {
            return (!input.is_empty()).then_some(());
        }
        number += option_value(field >> 4, &mut input)?;
        if number > 65535 {
            return None;
        }
        let size = option_value(field & 15, &mut input)?;
        input.split_off(..size)?;
    }
    Some(())
}

/// 解析 CoAP 选项的扩展差值或长度，保留值不能作为选项
fn option_value(field: u8, input: &mut &[u8]) -> Option<usize> {
    match field {
        0..=12 => Some(usize::from(field)),
        13 => Some(13 + usize::from(*input.split_off_first()?)),
        14 => Some(269 + word(input)?),
        _ => None,
    }
}

/// SSDP 搜索和设备通告须包含各自的关键头字段
pub(super) fn ssdp(input: &[u8]) -> Option<()> {
    let mut lines = std::str::from_utf8(input.strip_suffix(b"\r\n\r\n")?)
        .ok()?
        .split("\r\n");
    let search = match lines.next()? {
        "M-SEARCH * HTTP/1.1" => true,
        "NOTIFY * HTTP/1.1" => false,
        _ => return None,
    };
    let (mut host, mut target, mut action, mut usn) = (false, false, false, false);
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        if value.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        if name.eq_ignore_ascii_case("host") {
            host = true;
        } else if name.eq_ignore_ascii_case(if search { "st" } else { "nt" }) {
            target = true;
        } else if name.eq_ignore_ascii_case("usn") {
            usn = true;
        } else if search && name.eq_ignore_ascii_case("man") {
            action = value.eq_ignore_ascii_case("\"ssdp:discover\"");
        } else if !search && name.eq_ignore_ascii_case("nts") {
            action = matches!(value, "ssdp:alive" | "ssdp:byebye" | "ssdp:update");
        }
    }
    (host && target && action && (search || usn)).then_some(())
}

/// BACnet/IP 的 BVLC 功能码决定管理报文长度和 NPDU 起点
pub(super) fn bacnet(mut input: &[u8]) -> Option<()> {
    let size = input.len();
    if *input.split_off_first()? != 0x81 {
        return None;
    }
    let function = *input.split_off_first()?;
    if word(&mut input)? != size {
        return None;
    }
    match function {
        1 => return input.len().is_multiple_of(10).then_some(()),
        2 | 6 => return input.is_empty().then_some(()),
        5 => return (input.len() == 2).then_some(()),
        8 => return (input.len() == 6).then_some(()),
        4 => {
            input.split_off(..6)?;
        }
        9..=11 => {}
        _ => return None,
    }
    if *input.split_off_first()? != 1 {
        return None;
    }
    let control = *input.split_off_first()?;
    if control & 0x50 != 0 {
        return None;
    }
    for flag in [0x20, 0x08] {
        if control & flag != 0 {
            word(&mut input)?;
            short(&mut input)?;
        }
    }
    if control & 0x20 != 0 {
        input.split_off_first()?;
    }
    (control & 0x80 != 0 && !input.is_empty() || input.len() >= 2 && input[0] >> 4 <= 7)
        .then_some(())
}
