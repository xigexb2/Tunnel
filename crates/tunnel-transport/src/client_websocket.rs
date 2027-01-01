//! 设备经过 TLS 拨号并协商原生 WebSocket 入口

use super::{ClientConnector, Io, Socket, TransportToken, tune_tcp};
use crate::relay_transport::RelayFeatures;
use anyhow::{Context, Result, ensure};
use std::time::Duration;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::http::Uri;
use tunnel_protocol::{
    CONTROL, IO_TIMEOUT_SECS, device_profile::DeviceProfile, relay_protocol::RelayProtocols,
};

mod handshake;
mod native;
mod profile;
use handshake::upgrade_with_capabilities;
mod native_visitor;
mod visitor_carrier;

/// 生成控制握手使用的设备公开资料，可选声明受限角色。
pub async fn local_device_profile_with_role(role: Option<&str>) -> DeviceProfile {
    profile::local_with_role(role).await
}

/// 入口地址不接受用户信息和查询参数
pub async fn connect(endpoint: &str, path: &str, tls: &ClientConnector) -> Result<Socket> {
    connect_with_udp(endpoint, path, tls, false).await
}

/// 仅为支持多数据报的控制或访问连接声明能力。
pub async fn connect_with_udp(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    udp_session: bool,
) -> Result<Socket> {
    Ok(connect_with_capabilities(
        endpoint,
        path,
        tls,
        Capabilities {
            udp_session,
            ..Capabilities::default()
        },
    )
    .await?
    .0)
}

/// 能力随已认证控制连接协商，存量客户端仍可接入。
pub async fn connect_control(
    endpoint: &str,
    tls: &ClientConnector,
    p2p: bool,
    proxy_protocol: bool,
    relay_protocols: Option<RelayProtocols>,
    relay_compression: Option<bool>,
    heartbeat_secs: u16,
) -> Result<Socket> {
    connect_control_with_profile(
        endpoint,
        tls,
        p2p,
        proxy_protocol,
        relay_protocols,
        relay_compression,
        heartbeat_secs,
        profile::local().await,
    )
    .await
}

/// 使用调用方提供的设备画像建立控制连接，供 Endpoint 等独立角色声明能力。
#[allow(clippy::too_many_arguments)]
pub async fn connect_control_with_profile(
    endpoint: &str,
    tls: &ClientConnector,
    p2p: bool,
    proxy_protocol: bool,
    relay_protocols: Option<RelayProtocols>,
    relay_compression: Option<bool>,
    heartbeat_secs: u16,
    profile: DeviceProfile,
) -> Result<Socket> {
    ensure!(
        tunnel_protocol::control_auth::valid_heartbeat_secs(heartbeat_secs),
        "客户端控制心跳间隔无效"
    );
    Ok(connect_with_capabilities(
        endpoint,
        tunnel_protocol::CONTROL,
        tls,
        Capabilities {
            udp_session: true,
            p2p,
            proxy_protocol,
            relay_protocols,
            relay_compression,
            control_heartbeat: Some(heartbeat_secs),
            profile: Some(profile),
            config_snapshot: true,
            ddns: true,
            proxy_v1: true,
            ..Capabilities::default()
        },
    )
    .await?
    .0)
}

/// 在已完成双向认证的承载流内协商控制协议。
pub async fn negotiate_bridge_control(
    stream: Box<dyn Io>,
    heartbeat_secs: Option<u16>,
    relay_protocols: Option<RelayProtocols>,
) -> Result<Socket> {
    ensure!(
        heartbeat_secs.is_none_or(tunnel_protocol::control_auth::valid_heartbeat_secs),
        "客户端控制心跳间隔无效"
    );
    let managed = heartbeat_secs.is_some();
    native::negotiate(
        None,
        Socket::native(stream).with_protocol(tunnel_protocol::binary::envelope::Protocol::Control),
        tunnel_protocol::control_auth::Capabilities {
            udp_session: managed,
            proxy_protocol: managed,
            proxy_udp: managed,
            rotation: managed,
            config_snapshot: managed,
            heartbeat_secs,
            relay_protocols: relay_protocols.map(|protocols| protocols.to_string()),
            relay_compression: relay_protocols.map(|_| false),
            ..Default::default()
        },
        managed,
        if managed {
            Some(profile::local().await)
        } else {
            None
        },
    )
    .await
}

/// 旧网关未确认流量自报能力时，访问者只收发原有直连信令。
pub async fn connect_p2p_visit(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    attempt: Option<&str>,
) -> Result<(Socket, bool)> {
    p2p_visit(endpoint, path, tls, attempt, false).await
}

/// 网关确认预热模式后才发送本次直连的业务访问请求。
pub async fn connect_p2p_prewarm(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
) -> Result<(Socket, bool)> {
    p2p_visit(endpoint, path, tls, None, true).await
}

async fn p2p_visit(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    attempt: Option<&str>,
    p2p_prewarm: bool,
) -> Result<(Socket, bool)> {
    let caps = Capabilities {
        p2p_traffic: true,
        p2p_path_selection: true,
        p2p_attempt: attempt,
        p2p_prewarm,
        ..Capabilities::default()
    };
    connect_with_capabilities(endpoint, path, tls, caps).await
}

/// 中继请求保留失败的直连尝试编号。
pub async fn connect_p2p_fallback(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    attempt: &str,
) -> Result<Socket> {
    let caps = Capabilities {
        p2p_attempt: Some(attempt),
        ..Capabilities::default()
    };
    Ok(connect_with_capabilities(endpoint, path, tls, caps)
        .await?
        .0)
}

/// 访问端在冷却或重试额度耗尽时直接请求同一映射中继。
pub async fn connect_p2p_backoff(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    reason: tunnel_protocol::p2p::BackoffReason,
) -> Result<Socket> {
    let caps = Capabilities {
        p2p_backoff: Some(reason),
        ..Capabilities::default()
    };
    Ok(connect_with_capabilities(endpoint, path, tls, caps)
        .await?
        .0)
}

pub(super) async fn connect_relay(
    endpoint: &str,
    tls: &ClientConnector,
    relay_features: RelayFeatures,
    relay_tuning: crate::RelayClientTuning,
) -> Result<Socket> {
    Ok(connect_with_capabilities(
        endpoint,
        tunnel_protocol::RELAY,
        tls,
        Capabilities {
            relay_features,
            relay_tuning: Some(relay_tuning),
            ..Capabilities::default()
        },
    )
    .await?
    .0)
}

#[derive(Default)]
struct Capabilities<'a> {
    relay_features: RelayFeatures,
    relay_tuning: Option<crate::RelayClientTuning>,
    udp_session: bool,
    proxy_protocol: bool,
    relay_protocols: Option<RelayProtocols>,
    relay_compression: Option<bool>,
    control_heartbeat: Option<u16>,
    profile: Option<DeviceProfile>,
    config_snapshot: bool,
    ddns: bool,
    proxy_v1: bool,
    p2p: bool,
    p2p_traffic: bool,
    p2p_path_selection: bool,
    p2p_prewarm: bool,
    p2p_attempt: Option<&'a str>,
    p2p_backoff: Option<tunnel_protocol::p2p::BackoffReason>,
}

async fn connect_with_capabilities(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    caps: Capabilities<'_>,
) -> Result<(Socket, bool)> {
    if path == CONTROL && matches!(endpoint.split_once("://"), Some(("tls" | "tcp" | "ws", _))) {
        let address: Uri = endpoint.parse()?;
        let socket = native::connect(
            &address,
            tls,
            tunnel_protocol::control_auth::Capabilities {
                udp_session: caps.udp_session,
                proxy_protocol: caps.proxy_protocol,
                proxy_udp: caps.proxy_protocol,
                p2p: caps.p2p,
                p2p_candidates: true,
                rotation: true,
                config_snapshot: caps.config_snapshot,
                relay_protocols: caps.relay_protocols.map(|protocols| protocols.to_string()),
                relay_compression: caps.relay_compression,
                heartbeat_secs: caps.control_heartbeat,
            },
            caps.profile,
            caps.ddns,
            caps.proxy_v1,
        )
        .await?;
        return Ok((socket, false));
    }
    if !matches!(path, CONTROL | tunnel_protocol::RELAY)
        && matches!(
            endpoint.split_once("://"),
            Some(("tls" | "tcp" | "quic", _))
        )
    {
        return native_visitor::connect(endpoint, path, tls, caps).await;
    }
    if let Some(address) = endpoint.strip_prefix("ws://") {
        let uri: Uri = format!("wss://{address}{path}").parse()?;
        return timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
            let stream = visitor_carrier::connect(&uri, tls).await?;
            let access = super::oidc_token::load().await?;
            upgrade_with_capabilities(&uri, stream, &tls.token, caps, access).await
        })
        .await
        .context("设备 WS 业务入口连接超时")?;
    }
    let uri: Uri = format!("{endpoint}{path}").parse()?;
    ensure!(
        uri.scheme_str() == Some("wss")
            && uri.query().is_none()
            && uri.authority().is_some_and(|a| !a.as_str().contains('@')),
        "只支持合法的 wss 入口"
    );
    let host = uri.host().context("入口缺少主机")?.trim_matches(['[', ']']);
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let port = uri.port_u16().unwrap_or(443);
    let budget = caps
        .relay_tuning
        .map_or(Duration::from_secs(IO_TIMEOUT_SECS), |tuning| {
            Duration::from_millis(u64::from(tuning.dial_timeout_ms))
        });
    timeout(budget, async {
        let tcp = tls
            .dialer
            .connect_tcp(host, port)
            .await
            .context("拨号 WSS 入口")?;
        if let Some(tuning) = caps.relay_tuning {
            crate::tune_relay_tcp(&tcp, tuning.transport.tcp_keepalive_secs);
        } else {
            tune_tcp(&tcp);
        }
        let secured = tls
            .tls
            .connect(name, tcp)
            .await
            .context("建立入口 TLS 会话")?;
        let stream: Box<dyn Io> = Box::new(secured);
        let access = if path != tunnel_protocol::RELAY {
            super::oidc_token::load().await?
        } else {
            None
        };
        upgrade_with_capabilities(&uri, stream, &tls.token, caps, access).await
    })
    .await
    .context("入口连接超时")?
}

pub(super) async fn upgrade_client(
    uri: &Uri,
    stream: Box<dyn Io>,
    token: &TransportToken,
    relay_features: RelayFeatures,
) -> Result<Socket> {
    let caps = Capabilities {
        relay_features,
        ..Capabilities::default()
    };
    Ok(upgrade_with_capabilities(uri, stream, token, caps, None)
        .await?
        .0)
}
