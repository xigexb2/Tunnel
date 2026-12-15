//! 每次探测只发送一条 UDP 报文，在调度器设定的时限内核验同一目标的首个回包。

use super::probe::ProbeError;
use crate::{direct::direct_udp, relay::lifetime, work::probe_datagrams};
use hyper::StatusCode;
use tunnel_protocol::{
    Kind,
    frame::{Frame, MAX_UDP},
    proxy_protocol::{self, LOCAL_PROBE},
};
use tunnel_session::State;
use tunnel_storage::{Mapping, PublicHealthCheck, SERVER_PROVIDER};
use tunnel_transport as wire;

pub(super) async fn probe(
    state: &State,
    mapping: &Mapping,
    check: &PublicHealthCheck,
) -> Result<Option<StatusCode>, ProbeError> {
    let payload = decode(&check.udp_payload_hex)?;
    let expected = decode(&check.udp_expect_hex)?;
    if mapping.provider == SERVER_PROVIDER {
        return direct(mapping, &payload, &expected).await;
    }
    let addresses = mapping.proxy_protocol.map(|_| (LOCAL_PROBE, LOCAL_PROBE));
    let bound = probe_datagrams(state, mapping, addresses)
        .await
        .map_err(|_| ProbeError::Backend)?;
    let (mut out, mut input) = wire::split(bound.socket);
    tokio::select! {
        biased;
        _ = bound.device_use.cancelled() => Err(ProbeError::Backend),
        _ = tokio::time::sleep(lifetime(bound.expires)) => Err(ProbeError::Backend),
        result = async {
            wire::write_data(&mut out, Frame::Datagram(&payload).encode())
                .await.map_err(|_| ProbeError::Backend)?;
            let raw = wire::read_data(&mut input).await
                .map_err(|_| ProbeError::Backend)?.ok_or(ProbeError::Backend)?;
            let Ok(Frame::Datagram(response)) = Frame::decode(&raw) else {
                return Err(ProbeError::UdpResponse);
            };
            verify(response, &expected)
        } => result,
    }
}

async fn direct(
    mapping: &Mapping,
    payload: &[u8],
    expected: &[u8],
) -> Result<Option<StatusCode>, ProbeError> {
    let socket = direct_udp(&mapping.target)
        .await
        .map_err(|_| ProbeError::Backend)?;
    // 没有外部访问来源时发送 PROXY v2 LOCAL 标记，复用接收缓冲区组装探测报文。
    let mut buffer = vec![0; MAX_UDP];
    let packet = if let Some(version) = mapping.proxy_protocol {
        let header = proxy_protocol::encode(version, Kind::Udp, LOCAL_PROBE, LOCAL_PROBE)
            .map_err(|_| ProbeError::Backend)?;
        let header = header.as_ref();
        let end = header.len() + payload.len();
        buffer[..header.len()].copy_from_slice(header);
        buffer[header.len()..end].copy_from_slice(payload);
        &buffer[..end]
    } else {
        payload
    };
    let sent = socket.send(packet).await.map_err(|_| ProbeError::Backend)?;
    if sent != packet.len() {
        return Err(ProbeError::Backend);
    }
    let size = socket
        .recv(&mut buffer)
        .await
        .map_err(|_| ProbeError::Backend)?;
    verify(&buffer[..size], expected)
}

/// 空期望允许任意已收到的数据报，包含空报文。配置了期望内容时需全包匹配。
fn verify(response: &[u8], expected: &[u8]) -> Result<Option<StatusCode>, ProbeError> {
    if expected.is_empty() || expected == response {
        Ok(None)
    } else {
        Err(ProbeError::UdpResponse)
    }
}

fn decode(hex: &str) -> Result<Vec<u8>, ProbeError> {
    if hex.len() > 2048 || !hex.len().is_multiple_of(2) {
        return Err(ProbeError::UdpResponse);
    }
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| {
            let digit = |byte: u8| (byte as char).to_digit(16).ok_or(ProbeError::UdpResponse);
            Ok((digit(bytes[0])? * 16 + digit(bytes[1])?) as u8)
        })
        .collect()
}
