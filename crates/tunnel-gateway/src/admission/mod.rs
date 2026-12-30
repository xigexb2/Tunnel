//! 原生入口在申请工作票据或直连目标前执行有界首包识别。
//!
//! 创建时间：2026-12-30T12:09:00+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod datagram;
mod first;
mod messages;
mod packets;
mod quic;
mod shared;
mod tcp;

use anyhow::{Context, Result, bail, ensure};
pub(crate) use first::{during_setup, replay};
use std::time::Duration;
use tokio::{io::AsyncReadExt, net::TcpStream, sync::mpsc, time::timeout};
use tunnel_storage::Mapping;

/// 单个来源握手暂存的数据报数量及总负载上限。
pub(crate) const MAX_DATAGRAMS: usize = 16;
const MAX_INITIAL_BYTES: usize = 32 * 1024;
const INITIAL_TIMEOUT: Duration = Duration::from_secs(3);

enum Decision {
    Accept,
    Reject,
    NeedMore,
}

/// 超时由接入时确定的绝对截止时间控制，部分数据不会延长时限。
pub(crate) async fn read_tcp(socket: &mut TcpStream, mapping: &Mapping) -> Result<Vec<u8>> {
    if mapping.business_protocols.is_empty() {
        if !mapping.server_speaks_first {
            // 未筛选协议时只检查首字节，不取走内核缓冲中的数据。
            ensure!(socket.peek(&mut [0]).await? != 0, "对端未发送业务数据");
        }
        return Ok(Vec::new());
    }
    let mut prefix = Vec::with_capacity(2048);
    let mut candidates = tcp::Candidates::new();
    loop {
        let previous = prefix.len();
        ensure!(previous < tcp::MAX_PREFIX, "首包识别已超出缓存上限");
        if previous == prefix.capacity() {
            prefix.reserve(1);
        }
        let mut limited = (&mut *socket).take((tcp::MAX_PREFIX - previous) as u64);
        ensure!(limited.read_buf(&mut prefix).await? != 0, "首包不完整");
        match candidates.classify(&mapping.business_protocols, &prefix, previous) {
            Decision::Accept => return Ok(prefix),
            Decision::Reject => bail!("首包不符合允许的 TCP 业务协议"),
            Decision::NeedMore => {}
        }
    }
}

/// 每个来源会话独占一个队列和握手窗口，未通过时连同待发数据一起丢弃。
pub(crate) async fn read_udp(
    queue: &mut mpsc::Receiver<Vec<u8>>,
    protocols: &[String],
) -> Result<Vec<Vec<u8>>> {
    if protocols.is_empty() {
        return Ok(Vec::new());
    }
    timeout(INITIAL_TIMEOUT, async {
        let mut inspector = quic::Inspector::default();
        let mut pending = Vec::new();
        let mut remaining = MAX_INITIAL_BYTES;
        for _ in 0..MAX_DATAGRAMS {
            let raw = queue.recv().await.context("等待 UDP 握手时来源已关闭")?;
            // 队列中的首字节为隧道数据报帧类型，识别器只读取原始载荷。
            let payload = raw.get(1..).context("数据报缺少帧头")?;
            // 独立数据报只检查首包。进入 QUIC 重组后，禁止以另一协议放行未验证的前序包。
            if pending.is_empty() {
                let mut quic = false;
                for name in protocols {
                    let matched = match name.as_str() {
                        "quic" | "http3" | "doq" | "smb_quic" | "mqtt_quic" | "libp2p_quic"
                        | "moq" | "rtp_quic" => {
                            quic = true;
                            false
                        }
                        "dns" | "mdns" | "llmnr" | "sip" | "stun" | "turn" => {
                            shared::udp(name, payload)
                        }
                        "openvpn_udp" | "l2tp" | "vxlan" | "geneve" | "gtpu" | "gtpc" | "pfcp"
                        | "dhcpv6" | "nbns" | "nat_pmp" | "pcp" | "sflow" | "rip" | "bfd"
                        | "hsrp" | "ptp" => packets::matches(name, payload),
                        "mqtt_sn" | "knx_ip" | "fins_udp" | "artnet" | "sacn" | "osc" | "srt"
                        | "udt" | "rtp_midi" | "bittorrent_dht" | "utp" | "source_query"
                        | "bedrock" => messages::matches(name, payload),
                        _ => datagram::matches(name, payload),
                    };
                    if matched {
                        return Ok(vec![raw]);
                    }
                }
                ensure!(quic, "首包不符合允许的 UDP 业务协议");
            }
            remaining = remaining
                .checked_sub(payload.len())
                .context("UDP 握手过长")?;
            let decision = inspector.inspect(protocols, payload);
            pending.push(raw);
            match decision {
                Decision::Accept => return Ok(pending),
                Decision::Reject => bail!("首包不符合允许的 UDP 业务协议"),
                Decision::NeedMore => {}
            }
        }
        bail!("UDP 握手数据报过多")
    })
    .await
    .context("等待 UDP 握手超时")?
}
