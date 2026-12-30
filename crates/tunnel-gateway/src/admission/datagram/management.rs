//! 检查网络管理、认证与流量导出的数据报封装
//!
//! 创建时间：2026-12-30T13:02:19+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::word;

/// SNMPv1/v2c 和 v3 使用不同的安全头，先限定完整的 BER 消息范围
pub(super) fn snmp(mut input: &[u8]) -> Option<()> {
    let mut message = field(&mut input, 0x30)?;
    if !input.is_empty() {
        return None;
    }
    match field(&mut message, 2)? {
        [0 | 1] => {
            field(&mut message, 4)?;
            pdu(&mut message)?;
        }
        [3] => {
            let mut header = field(&mut message, 0x30)?;
            integer(&mut header)?;
            integer(&mut header)?;
            let [flags] = field(&mut header, 4)? else {
                return None;
            };
            integer(&mut header)?;
            if !header.is_empty() || flags & !7 != 0 || flags & 3 == 2 {
                return None;
            }
            field(&mut message, 4)?;
            if flags & 2 != 0 {
                if field(&mut message, 4)?.is_empty() {
                    return None;
                }
            } else {
                let mut scoped = field(&mut message, 0x30)?;
                field(&mut scoped, 4)?;
                field(&mut scoped, 4)?;
                pdu(&mut scoped)?;
                if !scoped.is_empty() {
                    return None;
                }
            }
        }
        _ => return None,
    }
    message.is_empty().then_some(())
}

/// 检查请求或通知头及变量绑定，限定嵌套层级
fn pdu(input: &mut &[u8]) -> Option<()> {
    let kind = *input.first()?;
    let mut body = field(input, kind)?;
    match kind {
        0xa0 | 0xa1 | 0xa3 | 0xa5..=0xa7 => {
            integer(&mut body)?;
            integer(&mut body)?;
            integer(&mut body)?;
        }
        0xa4 => {
            field(&mut body, 6)?;
            if field(&mut body, 0x40)?.len() != 4 {
                return None;
            }
            integer(&mut body)?;
            integer(&mut body)?;
            field(&mut body, 0x43)?;
        }
        _ => return None,
    }
    let mut bindings = field(&mut body, 0x30)?;
    while !bindings.is_empty() {
        let mut binding = field(&mut bindings, 0x30)?;
        if field(&mut binding, 6)?.is_empty() {
            return None;
        }
        let tag = *binding.first()?;
        field(&mut binding, tag)?;
        if !binding.is_empty() {
            return None;
        }
    }
    body.is_empty().then_some(())
}

/// SNMP 头部使用有符号 32 位整数
fn integer(input: &mut &[u8]) -> Option<()> {
    (1..=4).contains(&field(input, 2)?.len()).then_some(())
}

/// BER 仅允许确定长度，长度字节数受单个 UDP 数据报上限约束
fn field<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    if *input.split_off_first()? != tag {
        return None;
    }
    let size = match *input.split_off_first()? {
        n @ 0..=127 => usize::from(n),
        0x81 => usize::from(*input.split_off_first()?),
        0x82 => word(input)?,
        _ => return None,
    };
    input.split_off(..size)
}

/// RADIUS 请求需具备完整认证字段和合法属性序列，不检查共享密钥
pub(super) fn radius(mut input: &[u8]) -> Option<()> {
    let size = input.len();
    let kind = *input.split_off_first()?;
    input.split_off_first()?;
    if !matches!(kind, 1 | 4 | 12 | 40 | 43) || size > 4096 || word(&mut input)? != size {
        return None;
    }
    input.split_off(..16)?;
    if input.is_empty() {
        return None;
    }
    while let Some(&tag) = input.split_off_first() {
        let len = usize::from(*input.split_off_first()?);
        if tag == 0 || len < 3 || (tag == 80 && len != 18) {
            return None;
        }
        input.split_off(..len - 2)?;
    }
    Some(())
}

/// IPFIX 版本号 10，头部长度包含所有集合
pub(super) fn ipfix(mut input: &[u8]) -> Option<()> {
    let size = input.len();
    if word(&mut input)? != 10 || word(&mut input)? != size {
        return None;
    }
    input.split_off(..12)?;
    sets(input, true)
}

/// NetFlow v5 按固定记录长度校验，v9 按流集合边界校验
pub(super) fn netflow(mut input: &[u8]) -> Option<()> {
    let version = word(&mut input)?;
    let count = word(&mut input)?;
    match version {
        5 if (1..=30).contains(&count) => (input.len() == 20 + count * 48).then_some(()),
        9 if count > 0 => {
            input.split_off(..16)?;
            sets(input, false)
        }
        _ => None,
    }
}

/// 模板集合至少容纳一个模板头，数据集合的编号从 256 开始
fn sets(mut input: &[u8], ipfix: bool) -> Option<()> {
    if input.is_empty() {
        return None;
    }
    while !input.is_empty() {
        let id = word(&mut input)?;
        let size = word(&mut input)?.checked_sub(4)?;
        let mut body = input.split_off(..size)?;
        if id >= 256 && size > 0 {
            continue;
        }
        if !matches!((ipfix, id), (true, 2 | 3) | (false, 0 | 1)) {
            return None;
        }
        let template = word(&mut body)?;
        let count = word(&mut body)?;
        if template < 256 && !(ipfix && template == id && count == 0) {
            return None;
        }
        if !ipfix && id == 1 {
            let option_len = word(&mut body)?;
            if count + option_len > body.len() || count == 0 {
                return None;
            }
        } else if count * 4 > body.len() || (!ipfix && count == 0) {
            return None;
        }
    }
    Some(())
}
