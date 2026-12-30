//! 分派工业、音视频及点对点服务的 UDP 首报文校验。
//!
//! 创建时间：2026-12-30T13:08:25+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod devices;
mod media;
mod osc;
mod peer;

/// 仅识别第一个完整的客户端数据报，不在不同 UDP 来源间共享状态。
pub(super) fn matches(name: &str, data: &[u8]) -> bool {
    match name {
        "mqtt_sn" => devices::mqtt_sn(data),
        "knx_ip" => devices::knx_ip(data),
        "fins_udp" => devices::fins_udp(data),
        "artnet" => media::artnet(data),
        "sacn" => media::sacn(data),
        "osc" => osc::packet(data, 0).is_some(),
        "srt" | "udt" => media::handshake(name, data),
        "rtp_midi" => media::midi(data),
        "bittorrent_dht" => peer::dht(data).is_some(),
        "utp" => peer::utp(data),
        "source_query" => peer::source(data),
        "bedrock" => peer::bedrock(data),
        _ => false,
    }
}

/// 调用方先确认字段完整，再按网络序读取长度或类型。
fn word(field: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([field[0], field[1]]))
}
