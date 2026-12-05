//! 用独立保存的 V1 线上字节验证编解码和固定握手标识

use anyhow::{Context, Result};
use tunnel_protocol::{
    CONTROL_WS_PROTOCOL, PEER_GENERATION, RELAY_WS_PROTOCOL, Request, Response,
    VISIT_OUTER_WS_PROTOCOL, VISITOR_WS_PROTOCOL,
    binary::{
        self,
        envelope::{self, Protocol},
        message::WireMessage,
    },
    control_auth,
    frame::Frame,
    managed_visitors::Kind,
    p2p::{self, CandidateReport, lease},
    proxy_protocol, relay_auth,
    relay_protocol::{RelayProtocol, RelayWork, RelayWorkMode},
    snapshot, visitor_auth,
};
use uuid::Uuid;

const TICKET: Uuid = Uuid::from_u128(0x00112233_4455_6677_8899_aabbccddeeff);
const EPOCH: Uuid = Uuid::from_u128(0xfedcba98_7654_3210_fedc_ba9876543210);
const TEST_AUTHORIZATION: &str = "Bearer wire-fixture";
const V1_FIXTURES: &str = include_str!("fixtures/v1.hex");

#[test]
fn forwards_proxy_headers_only_as_v2() -> Result<()> {
    let fields = |version| {
        std::collections::BTreeMap::from([
            ("op", "open_proxy_tcp"),
            ("ticket", "00112233-4455-6677-8899-aabbccddeeff"),
            ("target", "127.0.0.1:80"),
            ("version", version),
            ("source", "192.0.2.1:1234"),
            ("destination", "198.51.100.2:443"),
        ])
    };
    assert!(binary::decode::<Response>(&binary::encode(&fields("v1"))?).is_err());
    let Response::OpenProxyTcp {
        version,
        source,
        destination,
        ..
    } = binary::decode(&binary::encode(&fields("v2"))?)?
    else {
        anyhow::bail!("PROXY v2 工作命令未识别");
    };
    assert_eq!(version, proxy_protocol::Version::V2);
    assert!(binary::decode::<proxy_protocol::Version>(&binary::encode(&"v1")?).is_err());
    assert_eq!(
        proxy_protocol::encode(version, tunnel_protocol::Kind::Tcp, source, destination)?.as_ref(),
        b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\xc0\0\x02\x01\xc6\x33\x64\x02\x04\xd2\x01\xbb"
    );
    Ok(())
}

#[test]
fn keeps_v1_handshake_identifiers_compatible() {
    assert_eq!(control_auth::TLS_ALPN, b"xigexb-control/msgpack/1");
    assert_eq!(
        control_auth::POLICY_TLS_ALPN,
        b"xigexb-control/msgpack/policy/1"
    );
    assert_eq!(
        control_auth::REVISION_TLS_ALPN,
        b"xigexb-control/msgpack/revision/1"
    );
    assert_eq!(
        control_auth::MANAGED_P2P_TLS_ALPN,
        b"xigexb-control/msgpack/p2p/1"
    );
    assert_eq!(
        control_auth::DEVICE_LOG_TLS_ALPN,
        b"xigexb-control/msgpack/logs/1"
    );
    assert_eq!(
        control_auth::MAPPING_ASSIGNMENT_TLS_ALPN,
        b"xigexb-control/msgpack/map/1"
    );
    assert_eq!(
        control_auth::XTCP_RETRY_TLS_ALPN,
        b"xigexb-control/msgpack/xtcp-retry/1"
    );
    assert_eq!(
        control_auth::LIVENESS_TLS_ALPN,
        b"xigexb-control/msgpack/liveness/1"
    );
    assert_eq!(relay_auth::TLS_ALPN, b"xigexb-relay/msgpack/1");
    assert_eq!(visitor_auth::TLS_ALPN, b"xigexb-visitor/msgpack/1");
    assert_eq!(CONTROL_WS_PROTOCOL, "xigexb-tunnel.control.msgpack.v1");
    assert_eq!(RELAY_WS_PROTOCOL, "xigexb-tunnel.relay.msgpack.v1");
    assert_eq!(VISITOR_WS_PROTOCOL, "xigexb-tunnel.visitor.msgpack.v1");
    assert_eq!(
        control_auth::OUTER_WS_PROTOCOL,
        "xigexb-tunnel.control-inner-tls.msgpack.v1"
    );
    assert_eq!(
        relay_auth::OUTER_WS_PROTOCOL,
        "xigexb-tunnel.relay-inner-tls.msgpack.v1"
    );
    assert_eq!(
        VISIT_OUTER_WS_PROTOCOL,
        "xigexb-tunnel.visit-inner-tls.msgpack.v1"
    );
}

fn fixture(name: &str) -> Result<Vec<u8>> {
    let hex = V1_FIXTURES
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(case, hex)| (case == name).then_some(hex))
        .with_context(|| format!("缺少 V1 样本 {name}"))?;
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty(), "V1 样本 {name} 长度无效");
    pairs
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn check_message<T: WireMessage>(
    name: &str,
    protocol: Protocol,
    sequence: u16,
    current: T,
) -> Result<()> {
    let known = fixture(name)?;
    let payload = binary::encode(&current)?;
    let generated = envelope::encode(protocol, sequence, current.command(), &payload)?;
    assert_eq!(generated, known, "V1 样本 {name} 的编码变化");

    let (command, old_payload) = envelope::decode(&known, protocol, sequence)?;
    let decoded: T = binary::decode(old_payload)?;
    assert_eq!(decoded.command(), command, "V1 样本 {name} 的命令不匹配");
    assert_eq!(
        binary::encode(&decoded)?,
        old_payload,
        "无法还原 V1 样本 {name}"
    );
    Ok(())
}

#[test]
fn decodes_and_encodes_v1_handshakes() -> Result<()> {
    check_message(
        "control_hello",
        Protocol::Control,
        0,
        control_auth::Hello {
            generation: PEER_GENERATION,
            authorization: TEST_AUTHORIZATION.into(),
            oidc_access: None,
            capabilities: control_auth::Capabilities {
                udp_session: true,
                proxy_protocol: true,
                p2p: true,
                rotation: true,
                config_snapshot: true,
                relay_protocols: Some("tcp,wss".into()),
                ..Default::default()
            },
            profile: None,
        },
    )?;
    check_message(
        "control_ready",
        Protocol::Control,
        0,
        control_auth::Ready {
            generation: PEER_GENERATION,
            heartbeat_secs: Some(10),
        },
    )?;
    check_message(
        "relay_hello",
        Protocol::Relay,
        0,
        relay_auth::Hello {
            generation: PEER_GENERATION,
            authorization: TEST_AUTHORIZATION.into(),
            features: relay_auth::RelayFeatures {
                multiplex: true,
                compression: true,
            },
        },
    )?;
    check_message(
        "relay_ready",
        Protocol::Relay,
        0,
        relay_auth::Ready {
            generation: PEER_GENERATION,
            features: Default::default(),
        },
    )?;
    check_message(
        "visitor_hello",
        Protocol::Visitor,
        0,
        visitor_auth::Hello {
            generation: PEER_GENERATION,
            path: "fixture".into(),
            authorization: TEST_AUTHORIZATION.into(),
            oidc_access: None,
            udp_session: true,
            p2p_traffic: true,
            p2p_prewarm: false,
            p2p_attempt: Some(EPOCH),
            p2p_backoff: None,
        },
    )?;
    check_message(
        "visitor_ready",
        Protocol::Visitor,
        0,
        visitor_auth::Ready {
            generation: PEER_GENERATION,
            p2p_traffic: true,
            p2p_prewarm: false,
        },
    )
}

#[test]
fn decodes_and_encodes_v1_business_negotiation() -> Result<()> {
    let revision = snapshot::WorkRevision {
        revision: 257,
        generation: EPOCH,
    };
    check_message("heartbeat", Protocol::Control, 1, Request::ControlHeartbeat)?;
    check_message(
        "config_install",
        Protocol::Control,
        2,
        Response::ConfigSnapshot {
            message: snapshot::Command::Install {
                version: snapshot::Version {
                    operation_id: TICKET,
                    revision: 257,
                },
                path: "fixture".into(),
                target: Some("127.0.0.1:8080".into()),
            },
        },
    )?;
    check_message(
        "open_versioned",
        Protocol::Control,
        0x1234,
        Response::OpenVersioned {
            protocol: Some(RelayProtocol::Tcp),
            work: RelayWork {
                ticket: TICKET,
                target: "127.0.0.1:8080".parse()?,
                target_authority: None,
                target_settings: None,
                source: None,
                mode: RelayWorkMode::Tcp,
                compression: None,
            },
            revision,
        },
    )?;
    check_message(
        "bind_versioned",
        Protocol::Relay,
        1,
        Request::BindVersioned {
            ticket: TICKET,
            revision,
        },
    )?;
    check_message(
        "visit_managed",
        Protocol::Visitor,
        1,
        Request::VisitManaged {
            grant: TICKET,
            kind: Kind::Sudp,
        },
    )?;
    check_message(
        "p2p_candidates",
        Protocol::Visitor,
        2,
        Request::P2pCandidates {
            report: CandidateReport {
                reflexive: Some("192.0.2.24:6543".parse()?),
                assisted: Some("[2001:db8::a]:6543".parse()?),
            },
        },
    )
}

#[test]
fn keeps_v1_raw_frames_and_xtcp_probe_compatible() -> Result<()> {
    for (name, frame) in [
        ("tcp_data", Frame::Tcp(b"\x00abc")),
        ("tcp_half_close", Frame::HalfClose),
        ("empty_udp", Frame::Datagram(b"")),
        ("udp_data", Frame::Datagram(b"\x00udp")),
    ] {
        let known = fixture(name)?;
        assert_eq!(frame.encode(), known);
        assert_eq!(Frame::decode(&known)?, frame);
    }

    let known = fixture("xtcp_probe")?;
    assert_eq!(p2p::probe_packet(TICKET, EPOCH).as_slice(), known);
    assert_eq!(p2p::parse_probe(&known), Some((TICKET, EPOCH)));
    Ok(())
}

#[test]
fn preserves_signed_xtcp_lease_frame_with_pqc_signing_domain() -> Result<()> {
    let offer = lease::Offer {
        scope: lease::Scope {
            issuer: "issuer".into(),
            access_id: TICKET,
            owner: "owner".into(),
            path: "fixture".into(),
            revision: 257,
            peers: [
                lease::Endpoint {
                    device: "visitor".into(),
                    control_certificate: "visitor-control".into(),
                    control_epoch: EPOCH,
                    direct_certificate: "visitor-direct".into(),
                },
                lease::Endpoint {
                    device: "provider".into(),
                    control_certificate: "provider-control".into(),
                    control_epoch: TICKET,
                    direct_certificate: "provider-direct".into(),
                },
            ],
        },
        audience: lease::Audience::Provider,
        key: vec![],
    };
    let lease = lease::Lease {
        sequence: 5,
        issued_at: 1_800_000_000,
        expires_at: 1_800_000_030,
        signature: vec![0, 255],
    };
    assert_eq!(
        offer.scope.signing_bytes(offer.audience, &lease),
        fixture("xtcp_signing_bytes")?
    );
    check_message(
        "p2p_signed_lease",
        Protocol::Visitor,
        3,
        Response::P2pSignedLease { lease },
    )
}
