//! 根据映射允许的协议检查完整的首个 UDP 数据报
//!
//! 创建时间：2026-12-30T13:00:05+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod management;
mod media;
mod security;
mod services;

/// 按报文结构筛选首次访问，后续认证和会话状态由目标服务负责
pub(super) fn matches(name: &str, data: &[u8]) -> bool {
    match name {
        "ntp" => services::ntp(data),
        "dhcp" => services::dhcp(data),
        "tftp" => services::tftp(data),
        "coap" => services::coap(data),
        "ssdp" => services::ssdp(data),
        "syslog" => return super::shared::udp(name, data),
        "bacnet" => services::bacnet(data),
        "snmp" => management::snmp(data),
        "radius" => management::radius(data),
        "ipfix" => management::ipfix(data),
        "netflow" => management::netflow(data),
        "wireguard" => security::wireguard(data),
        "dtls" => security::dtls(data),
        "ikev2" => security::ikev2(data),
        "rtp" => media::rtp(data),
        "rtcp" => media::rtcp(data),
        _ => None,
    }
    .is_some()
}

/// 读取两字节网络序无符号整数，用于长度、类型和计数
fn word(input: &mut &[u8]) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes(
        input.split_off(..2)?.try_into().ok()?,
    )))
}

/// 读取单字节长度的向量
fn short<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(*input.split_off_first()?);
    input.split_off(..length)
}

/// 读取双字节长度的向量
fn vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = word(input)?;
    input.split_off(..length)
}
