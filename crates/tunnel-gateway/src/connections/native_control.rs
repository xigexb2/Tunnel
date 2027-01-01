//! 控制入口的 TCP/TLS 与 WS 内层 TLS 握手

use super::{ControlCapabilities, Negotiated};
use anyhow::{Context, Result, bail, ensure};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::{HeaderMap, HeaderValue, StatusCode, header::AUTHORIZATION},
    },
};
use tunnel_protocol::{CONTROL, PEER_GENERATION, control_auth};
use tunnel_transport::{self as wire, Io, Socket, WsByteStream};

pub(super) async fn accept_carrier(tcp: TcpStream) -> Result<(Box<dyn Io>, bool)> {
    let mut prefix = [0];
    ensure!(tcp.peek(&mut prefix).await? != 0, "控制连接已关闭");
    match prefix[0] {
        0x16 => Ok((Box::new(tcp), false)),
        b'G' => {
            let stream = accept_hdr_async_with_config(
                Box::new(tcp) as Box<dyn Io>,
                outer_handshake,
                Some(wire::limits()),
            )
            .await?;
            Ok((Box::new(WsByteStream::new(stream)), true))
        }
        _ => bail!("控制入口需要 TLS 握手或 WebSocket Upgrade"),
    }
}

pub(super) async fn negotiate(
    stream: Box<dyn Io>,
    token: Option<&wire::TransportTokenGate>,
    compression_policy: bool,
    liveness: bool,
) -> Result<Negotiated> {
    let mut socket =
        Socket::native(stream).with_protocol(tunnel_protocol::binary::envelope::Protocol::Control);
    let hello: control_auth::Hello = wire::receive(&mut socket).await?;
    if let Some(token) = token {
        let mut header = HeaderValue::from_str(&hello.authorization).context("通信口令格式无效")?;
        header.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, header);
        ensure!(token.authorizes(&headers), "控制入口认证失败");
    } else {
        ensure!(
            hello.authorization.is_empty(),
            "MQTT 控制流不接受直连通信口令"
        );
    }

    let peer_generation = wire::check_generation(hello.generation)?;
    let access_token = hello
        .oidc_access
        .as_deref()
        .map(HeaderValue::from_str)
        .transpose()
        .context("设备 OIDC 标头无效")?
        .map(|mut token| {
            token.set_sensitive(true);
            token
        });
    if let Some(profile) = &hello.profile {
        profile.validate()?;
    }
    let caps = hello.capabilities;
    ensure!(
        caps.heartbeat_secs.is_some() == liveness
            && caps
                .heartbeat_secs
                .is_none_or(control_auth::valid_heartbeat_secs),
        "设备控制心跳间隔无效"
    );
    let heartbeat_secs = caps.heartbeat_secs;
    let relay_protocols = caps
        .relay_protocols
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|_| anyhow::anyhow!("工作中继能力声明无效"))?;
    ensure!(
        caps.relay_compression.is_none() || (compression_policy && relay_protocols.is_some()),
        "工作中继压缩能力声明无效"
    );
    let endpoint = hello
        .profile
        .as_ref()
        .is_some_and(tunnel_protocol::device_profile::DeviceProfile::is_endpoint);
    let capabilities = ControlCapabilities {
        endpoint,
        peer_generation,
        profile: hello.profile.map(Arc::new),
        udp_session: caps.udp_session,
        proxy_protocol: caps.proxy_protocol,
        proxy_udp: caps.proxy_udp,
        p2p: caps.p2p,
        p2p_candidates: caps.p2p_candidates,
        rotation: caps.rotation,
        config_snapshot: caps.config_snapshot,
        heartbeat_secs,
        relay_protocols,
        relay_compression: caps.relay_compression,
        ..ControlCapabilities::default()
    };
    wire::send(
        &mut socket,
        &control_auth::Ready {
            generation: PEER_GENERATION,
            heartbeat_secs,
        },
    )
    .await?;
    Ok(Negotiated {
        socket,
        path: CONTROL.to_owned(),
        capabilities,
        access_token,
        work: Default::default(),
    })
}

#[expect(clippy::result_large_err)]
fn outer_handshake(req: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
    let mut protocols = req.headers().get_all("sec-websocket-protocol").iter();
    if req.uri().path() != CONTROL
        || req.uri().query().is_some()
        || protocols
            .next()
            .is_none_or(|value| value != control_auth::OUTER_WS_PROTOCOL)
        || protocols.next().is_some()
    {
        let mut error = ErrorResponse::new(None);
        *error.status_mut() = StatusCode::FORBIDDEN;
        return Err(error);
    }
    response.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(control_auth::OUTER_WS_PROTOCOL),
    );
    Ok(response)
}
