//! 按首个完整 UDP 数据报识别隧道、移动核心网、地址配置和网络运维协议
//!
//! 创建时间：2026-12-30T13:08:03+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod configuration;
mod mobile;
mod monitoring;
mod overlay;

/// 只借用接收端持有的原报文，未知协议及超出数据报的字段一律拒绝
pub(super) fn matches(name: &str, data: &[u8]) -> bool {
    match name {
        "openvpn_udp" => overlay::openvpn(data),
        "l2tp" => overlay::l2tp(data),
        "vxlan" => overlay::vxlan(data),
        "geneve" => overlay::geneve(data),
        "gtpu" => mobile::gtpu(data),
        "gtpc" => mobile::gtpc(data),
        "pfcp" => mobile::pfcp(data),
        "dhcpv6" => configuration::dhcpv6(data),
        "nbns" => configuration::nbns(data),
        "nat_pmp" => configuration::nat_pmp(data),
        "pcp" => configuration::pcp(data),
        "sflow" => monitoring::sflow(data),
        "rip" => monitoring::rip(data),
        "bfd" => monitoring::bfd(data),
        "hsrp" => monitoring::hsrp(data),
        "ptp" => monitoring::ptp(data),
        _ => None,
    }
    .is_some()
}

/// 消费一个网络序双字节字段
fn word(data: &mut &[u8]) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes(
        data.split_off(..2)?.try_into().ok()?,
    )))
}

/// 消费一个网络序四字节字段
fn integer(data: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(data.split_off(..4)?.try_into().ok()?))
}

/// 读取双字节长度限定的消息体
fn block<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = word(data)?;
    data.split_off(..length)
}

/// 按封装协议检查内层 IPv4 或 IPv6 报文的声明长度
fn ip(data: &[u8]) -> Option<()> {
    match data.first()? >> 4 {
        4 if data.len() >= 20 => {
            let header = usize::from(data[0] & 15) * 4;
            let length = usize::from(u16::from_be_bytes([data[2], data[3]]));
            (header >= 20 && header <= length && length == data.len()).then_some(())
        }
        6 if data.len() >= 40 => {
            let payload = usize::from(u16::from_be_bytes([data[4], data[5]]));
            (40 + payload == data.len()).then_some(())
        }
        _ => None,
    }
}
